# ida_unicorn_func_emulator.py
# Emulate the current IDA function with Unicorn:
# - instruction and memory logging
# - before/after register snapshots with named diffs
# - execution restricted to the function boundaries
# - import stubs (WinAPI and others)
#
# Run:
#   In IDA, press Alt+F7 and select this script,
#   or use the IDA console:
#       >>> import ida_unicorn_func_emulator as U
#       >>> U.emulate_selected_function()

import idaapi
import idautils
import idc
import ida_lines

from unicorn import (
    Uc, UcError,
    UC_ARCH_X86, UC_MODE_32, UC_MODE_64,
    UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC,
    UC_HOOK_CODE,
    UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
    UC_HOOK_MEM_READ_UNMAPPED, UC_HOOK_MEM_WRITE_UNMAPPED, UC_HOOK_MEM_FETCH_UNMAPPED,
)

from unicorn.x86_const import (
    UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
    UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EBP, UC_X86_REG_ESP, UC_X86_REG_EIP,
    UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
    UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP, UC_X86_REG_RSP, UC_X86_REG_RIP, UC_X86_REG_EFLAGS 
)

# ----------------------------
# Configuration
# ----------------------------
STACK_BASE = 0x70000000
STACK_SIZE = 0x00100000  # 1MB

PRINT_INSTRUCTION = True
STOP_ON_RET = True
TRACE_EXECUTION = True
LOG_SIDEEFFECTS = True
MAX_STEPS = 200000

# None -> function under the cursor
FUNCTION_NAME = None

# Initial register values
INIT_REGS_32 = {
    UC_X86_REG_EAX: 0x0,
    UC_X86_REG_EBX: 0x0,
    UC_X86_REG_ECX: 0x0,
    UC_X86_REG_EDX: 0x0,
}
INIT_REGS_64 = {
    UC_X86_REG_RAX: 0x0,
    UC_X86_REG_RBX: 0x0,
    UC_X86_REG_RCX: 0x0,
    UC_X86_REG_RDX: 0x0,
}




# Scratch buffer
SCRATCH_BUF_ADDR = 0x60000000
SCRATCH_BUF_SIZE = 0x00001000
SCRATCH_INIT = b"\x41" * 64

SNAPSHOT_STACK_RADIUS = 0x100
SNAPSHOT_SCRATCH_RADIUS = 0x100

PAGE_SIZE = 0x1000

ENABLE_SNAPSHOTS = True

string = b"Yaroslav"
out_buf = SCRATCH_BUF_ADDR
in_buf = SCRATCH_BUF_ADDR + 0x100  # Example input data, placed after the output buffer
length = len(string)

FUNC_ARGS_DEFAULT = [out_buf, in_buf, length]

# Default arguments. Edit this list as needed for the target function.
#FUNC_ARGS_DEFAULT = [0x1111, 0x2222, 0x3333]

# ----------------------------
# Global state
# ----------------------------
FUNC_START = None
FUNC_END = None
EXEC_TRACE = []
STEP_COUNTER = 0
SIDEEFFECT_WRITES = []
GLOBAL_WRITES = []
MAPPED_PAGES = set()

# Optional custom import stubs
IMPORT_STUBS = {}

REG_NAMES = {
    UC_X86_REG_EAX: "EAX",
    UC_X86_REG_EBX: "EBX",
    UC_X86_REG_ECX: "ECX",
    UC_X86_REG_EDX: "EDX",
    UC_X86_REG_ESI: "ESI",
    UC_X86_REG_EDI: "EDI",
    UC_X86_REG_EBP: "EBP",
    UC_X86_REG_ESP: "ESP",
    UC_X86_REG_EIP: "EIP",
    UC_X86_REG_RAX: "RAX",
    UC_X86_REG_RBX: "RBX",
    UC_X86_REG_RCX: "RCX",
    UC_X86_REG_RDX: "RDX",
    UC_X86_REG_RSI: "RSI",
    UC_X86_REG_RDI: "RDI",
    UC_X86_REG_RBP: "RBP",
    UC_X86_REG_RSP: "RSP",
    UC_X86_REG_RIP: "RIP",
}

# ----------------------------
# Utilities
# ----------------------------
def is_64bit():
    inf = idaapi.get_inf_structure()
    return inf.is_64bit()


def get_ip_reg_id():
    return UC_X86_REG_RIP if is_64bit() else UC_X86_REG_EIP


def get_sp_reg_id():
    return UC_X86_REG_RSP if is_64bit() else UC_X86_REG_ESP


def get_func_ea():
    if FUNCTION_NAME:
        ea = idc.get_name_ea_simple(FUNCTION_NAME)
        if ea != idc.BADADDR:
            return ea
        raise RuntimeError(f"Function '{FUNCTION_NAME}' not found.")
    ea = idc.get_screen_ea()
    func = idaapi.get_func(ea)
    if not func:
        raise RuntimeError("Place the cursor inside a function or set FUNCTION_NAME.")
    return func.start_ea


def get_func_bounds(ea):
    func = idaapi.get_func(ea)
    if not func:
        raise RuntimeError("Could not determine the function boundaries.")
    return func.start_ea, func.end_ea


def read_bytes(ea, size):
    buf = idaapi.get_bytes(ea, size)
    if not buf:
        buf = b""
    return buf


def align_down(x, align=PAGE_SIZE):
    return x & ~(align - 1)


def align_up(x, align=PAGE_SIZE):
    return (x + (align - 1)) & ~(align - 1)


def page_range(start, end):
    p = align_down(start)
    end_al = align_up(end)
    while p < end_al:
        yield p
        p += PAGE_SIZE


def get_seg_by_addr(ea):
    return idaapi.getseg(ea)


def is_stack_addr(ea):
    seg = get_seg_by_addr(ea)
    if not seg:
        return False
    name = (idc.get_segm_name(seg.start_ea) or "").lower()
    return ".stack" in name or "stack" in name


def is_global_addr(ea):
    seg = get_seg_by_addr(ea)
    if not seg:
        return False
    name = (idc.get_segm_name(seg.start_ea) or "").lower()
    return any(x in name for x in [".data", ".rdata", ".bss", "data", "bss"])


def get_func_name(ea):
    n = idc.get_func_name(ea)
    return n or f"sub_{ea:X}"


def clean_ascii(s):
    res = []
    for ch in s:
        o = ord(ch)
        if 32 <= o < 127 or 0x0400 <= o <= 0x04FF:
            res.append(ch)
        elif ch in "\t ":
            res.append(ch)
        else:
            continue
    return "".join(res)


def disasm_line(ea):
    line = idaapi.generate_disasm_line(ea, 0)
    if not line:
        mnem = idaapi.print_insn_mnem(ea)
        if not mnem:
            return "?"
        opnds = []
        for i in range(idaapi.UA_MAXOP):
            o = idaapi.print_operand(ea, i)
            if not o:
                break
            opnds.append(o)
        line = mnem
        if opnds:
            line += " " + ", ".join(opnds)
    line = ida_lines.tag_remove(line)
    line = clean_ascii(line)
    return line or "?"


def is_inside_current_function(address):
    return FUNC_START is not None and FUNC_END is not None and FUNC_START <= address < FUNC_END


def is_inside_ida_segments(address):
    return idaapi.getseg(address) is not None


# ----------------------------
# Memory mapping
# ----------------------------
def map_page(mu, page_base, prot):
    if page_base in MAPPED_PAGES:
        return
    try:
        mu.mem_map(page_base, PAGE_SIZE, prot)
        MAPPED_PAGES.add(page_base)
    except UcError as e:
        print(f"[!] Failed to map page at {hex(page_base)}: {e}")


def map_segments(mu):
    global MAPPED_PAGES
    MAPPED_PAGES = set()

    print("[*] Mapping IDA segments into Unicorn...")

    segs = [idaapi.getseg(s) for s in idautils.Segments()]
    segs = [s for s in segs if s]
    segs.sort(key=lambda x: x.start_ea)

    for s in segs:
        start, end = s.start_ea, s.end_ea
        size = end - start
        if size <= 0:
            continue

        name = idc.get_segm_name(start) or "seg"

        prot = 0
        if s.perm & idaapi.SEGPERM_READ:
            prot |= UC_PROT_READ
        if s.perm & idaapi.SEGPERM_WRITE:
            prot |= UC_PROT_WRITE
        if s.perm & idaapi.SEGPERM_EXEC:
            prot |= UC_PROT_EXEC
        if prot == 0:
            prot = UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC

        for page_base in page_range(start, end):
            map_page(mu, page_base, prot)

        print(f"[+] Segment {name} mapped pages for {hex(start)}-{hex(end)} prot={prot}")

        try:
            data = read_bytes(start, size)
            if data:
                mu.mem_write(start, data)
        except UcError as e:
            print(f"[!] Failed to write segment {name} data: {e}")


def alloc_scratch(mu, addr=SCRATCH_BUF_ADDR, size=SCRATCH_BUF_SIZE, init=SCRATCH_INIT):
    base = align_down(addr)
    end = addr + size
    for page_base in page_range(base, end):
        map_page(mu, page_base, UC_PROT_READ | UC_PROT_WRITE)
    try:
        if init:
            mu.mem_write(addr, init[:size])
        print(f"[+] Scratch buffer at 0x{addr:X} size=0x{size:X}")
    except UcError as e:
        print(f"[!] Scratch alloc failed at 0x{addr:X}: {e}")


# ----------------------------
# Registers / stack / calling convention
# ----------------------------
def init_registers(mu, is64):
    regs = INIT_REGS_64 if is64 else INIT_REGS_32
    for reg, val in regs.items():
        mu.reg_write(reg, val)
    mu.reg_write(UC_X86_REG_EFLAGS, 0x202)  # IF=1




def setup_stack(mu, is64, func_args):
    base = align_down(STACK_BASE)
    end = STACK_BASE + STACK_SIZE

    for page_base in page_range(base, end):
        map_page(mu, page_base, UC_PROT_READ | UC_PROT_WRITE)

    stack_top = end - 0x100

    if is64:
        mu.reg_write(UC_X86_REG_RSP, stack_top)
        mu.reg_write(UC_X86_REG_RBP, stack_top - 0x20)
        regs = [UC_X86_REG_RCX, UC_X86_REG_RDX]
        for i, arg in enumerate(func_args[:len(regs)]):
            mu.reg_write(regs[i], arg)
        sp = stack_top
        for arg in reversed(func_args[len(regs):]):
            sp -= 8
            mu.mem_write(sp, int(arg).to_bytes(8, "little"))
        mu.reg_write(UC_X86_REG_RSP, sp)
    else:
        mu.reg_write(UC_X86_REG_ESP, stack_top)
        mu.reg_write(UC_X86_REG_EBP, stack_top - 0x20)
        sp = stack_top
        for arg in reversed(func_args):
            sp -= 4
            mu.mem_write(sp, int(arg).to_bytes(4, "little"))
        # Add a dummy return address
        sp -= 4
        mu.mem_write(sp, (FUNC_END).to_bytes(4, "little"))
        mu.reg_write(UC_X86_REG_ESP, sp)



def guess_calling_convention(ea):
    is64 = is_64bit()
    name = get_func_name(ea)
    if is64:
        cc = "x64"
    else:
        if "@" in name and name.split("@")[-1].isdigit():
            cc = "stdcall"
        else:
            cc = "cdecl"
    print(f"[cc] Guessed calling convention for {name}: {cc}")
    return cc


def prepare_args_for_call(mu, ea, func_args):
    guess_calling_convention(ea)
    setup_stack(mu, is_64bit(), func_args)


def get_unicorn():
    arch = UC_ARCH_X86
    mode = UC_MODE_64 if is_64bit() else UC_MODE_32
    return Uc(arch, mode)


# ----------------------------
# Snapshots
# ----------------------------
def snapshot_state(mu, label="snapshot"):
    if not ENABLE_SNAPSHOTS:
        return {"label": label, "regs": {}, "mem": {}}

    snap = {"label": label, "regs": {}, "mem": {}}
    is64 = is_64bit()

    if is64:
        reg_list = [UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
                    UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP, UC_X86_REG_RSP, UC_X86_REG_RIP]
    else:
        reg_list = [UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
                    UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EBP, UC_X86_REG_ESP, UC_X86_REG_EIP]

    for r in reg_list:
        snap["regs"][r] = mu.reg_read(r)

    sp_reg = get_sp_reg_id()
    sp = snap["regs"][sp_reg]

    stack_start = max(align_down(sp - SNAPSHOT_STACK_RADIUS), STACK_BASE)
    stack_end = stack_start + 2 * SNAPSHOT_STACK_RADIUS
    try:
        d = mu.mem_read(stack_start, stack_end - stack_start)
        snap["mem"]["stack"] = (stack_start, bytes(d))
    except UcError:
        snap["mem"]["stack"] = (stack_start, b"")

    scratch_start = SCRATCH_BUF_ADDR
    scratch_end = SCRATCH_BUF_ADDR + SNAPSHOT_SCRATCH_RADIUS * 2
    try:
        d2 = mu.mem_read(scratch_start, scratch_end - scratch_start)
        snap["mem"]["scratch"] = (scratch_start, bytes(d2))
    except UcError:
        snap["mem"]["scratch"] = (scratch_start, b"")

    print(f"[snap] Snapshot '{label}' taken")
    return snap


def diff_snapshots(s1, s2):
    if not ENABLE_SNAPSHOTS:
        return
    print(f"=== Snapshot diff: '{s1.get('label')}' -> '{s2.get('label')}' ===")
    regs_sorted = sorted(s1["regs"].keys(), key=lambda r: REG_NAMES.get(r, f"REG_{r}"))
    for r in regs_sorted:
        name = REG_NAMES.get(r, f"REG_{r}")
        v1 = s1["regs"].get(r)
        v2 = s2["regs"].get(r)
        if v1 != v2:
            print(f"  {name}: 0x{v1:X} -> 0x{v2:X}")


# ----------------------------
# Generic import stubs
# ----------------------------
def extract_api_basename(name):
    """
    Extract the base name from an import name.
    Examples:
      "__imp__SetErrorMode@4" -> "SetErrorMode"
      "kernel32_SetErrorMode" -> "SetErrorMode"
    """
    if not name:
        return ""
    for pref in ("__imp__", "imp_", "__imp_"):
        if name.startswith(pref):
            name = name[len(pref):]
            break
    if "_" in name and name.lower().split("_")[0].endswith("dll"):
        name = name.split("_", 1)[1]
    if "@" in name:
        name = name.split("@")[0]
    return name


def default_import_stub(mu, api_name):
    """
    Stub for imported functions.
    Change nothing except EAX/RAX, whose value is selected by function name.
    """
    ip_reg = get_ip_reg_id()
    sp_reg = get_sp_reg_id()
    ip = mu.reg_read(ip_reg)
    sp = mu.reg_read(sp_reg)

    base = api_name or "unknown"
    low = base.lower()

    print(f"[stub] {base} called at 0x{ip:X}, ESP=0x{sp:X}")

    ret = 0

    if low.startswith(("is", "has")):
        ret = 0
    elif "getcurrentthread" in low:
        ret = 0x1234
    elif "getconsoleoutputcp" in low:
        ret = 866
    elif "getcommandlinew" in low or "getcommandlinea" in low:
        s = "C:\\fake.exe arg1 arg2"
        if low.endswith("w"):
            data = s.encode("utf-16le") + b"\x00\x00"
        else:
            data = s.encode("ansi", errors="ignore") + b"\x00"
        try:
            mu.mem_write(SCRATCH_BUF_ADDR, data)
            ret = SCRATCH_BUF_ADDR
        except UcError as e:
            print(f"[stub] {base}: failed to write fake cmdline: {e}")
    elif low.startswith("get"):
        ret = 1
    elif low.startswith(("set", "close", "free", "release")):
        ret = 1
    elif any(x in low for x in ("handle", "thread", "process", "file")):
        ret = 0x1234
    else:
        ret = 0

    if is_64bit():
        mu.reg_write(UC_X86_REG_RAX, ret)
    else:
        mu.reg_write(UC_X86_REG_EAX, ret)


def register_import_stub(api_name, handler):
    IMPORT_STUBS[api_name.lower()] = handler


def handle_import_call(mu, address, size):
    """
    Handle a call to an import:
    - determine the API name
    - invoke a custom stub (if registered) or default_import_stub
    - do NOT jump to the actual address; simply advance IP past the call
    """
    mnem = idaapi.print_insn_mnem(address)
    if not mnem or mnem.lower() != "call":
        return False

    otype = idc.get_operand_type(address, 0)
    if otype not in (idc.o_mem, idc.o_far, idc.o_near, idc.o_displ, idc.o_phrase):
        return False

    op_val = idc.get_operand_value(address, 0)
    if op_val == idc.BADADDR:
        return False

    name = idc.get_name(op_val, idc.GN_VISIBLE)
    if not name:
        name = idc.get_name(address, idc.GN_VISIBLE)
        if not name:
            return False

    base_name = extract_api_basename(name)
    if not base_name:
        return False

    print(f"[api] call import: {base_name} (raw name: {name}) at 0x{address:X}")

    handler = IMPORT_STUBS.get(base_name.lower(), None)
    if handler is None:
        handler = lambda mu_, api_name_=base_name: default_import_stub(mu_, api_name_)

    handler(mu, base_name)

    ip_reg = get_ip_reg_id()
    mu.reg_write(ip_reg, address + size)

    return True


# ----------------------------
# Hooks
# ----------------------------
def hook_code(mu, address, size, user_data):
    global STEP_COUNTER
    STEP_COUNTER += 1

    if STEP_COUNTER > MAX_STEPS:
        print("[stop] Max steps reached, stopping emulation")
        mu.emu_stop()
        return

    if not is_inside_current_function(address):
        print(f"[stop] left function range: 0x{address:X} not in [0x{FUNC_START:X}, 0x{FUNC_END:X})")
        mu.emu_stop()
        return

    if not is_inside_ida_segments(address):
        print(f"[stop] EIP 0x{address:X} is outside all IDA segments, stopping")
        mu.emu_stop()
        return

    insn = idaapi.insn_t()
    if not idaapi.decode_insn(insn, address):
        print(f"[stop] unable to decode instruction at 0x{address:X}, stopping")
        mu.emu_stop()
        return

    if TRACE_EXECUTION:
        EXEC_TRACE.append(address)

    if PRINT_INSTRUCTION:
        print(f"[code] 0x{address:016X}: {disasm_line(address)}")

    mnem = idaapi.print_insn_mnem(address)
    if mnem and mnem.lower() == "call":
        if handle_import_call(mu, address, size):
            return

    if STOP_ON_RET and mnem and mnem.lower().startswith("ret"):
        print("[stop] ret encountered")
        mu.emu_stop()
        return


def hook_mem_invalid(mu, access, address, size, value, user_data):
    typ = "READ_UNMAPPED" if access == UC_HOOK_MEM_READ_UNMAPPED else \
          "WRITE_UNMAPPED" if access == UC_HOOK_MEM_WRITE_UNMAPPED else \
          "FETCH_UNMAPPED"
    print(f"[mem-invalid] {typ} at 0x{address:016X}, size={size}")

    page_base = align_down(address)
    try:
        map_page(mu, page_base, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        mu.mem_write(page_base, b"\x00" * PAGE_SIZE)
        print(f"[+] Lazy mapped page at 0x{page_base:X}")
        return True
    except UcError as e:
        print(f"[!] Failed to lazy-map page at 0x{page_base:X}: {e}")
        return False


def hook_mem_access(mu, access, address, size, value, user_data):
    global SIDEEFFECT_WRITES, GLOBAL_WRITES
    if access == UC_HOOK_MEM_READ:
        print(f"[mem] READ  0x{address:016X} size={size}")
    elif access == UC_HOOK_MEM_WRITE:
        print(f"[mem] WRITE 0x{address:016X} size={size} value=0x{value:X}")
        if LOG_SIDEEFFECTS:
            SIDEEFFECT_WRITES.append((address, size, value))
            if is_global_addr(address) and not is_stack_addr(address):
                GLOBAL_WRITES.append((address, size, value))


# ----------------------------
# Main logic
# ----------------------------
def make_unicorn_with_binary():
    mu = get_unicorn()
    map_segments(mu)
    alloc_scratch(mu)
    return mu

def dump_pointer_preview(mu, ptr, max_len=32):
    try:
        data = mu.mem_read(ptr, max_len)
        print(f"    preview @ 0x{ptr:X}: {data.hex(' ')}")
    except:
        print(f"    preview @ 0x{ptr:X}: <unreadable>")

def dump_function_arguments(mu, func_args):
    print("\n[argdump] Function arguments:")
    is64 = is_64bit()
    sp = mu.reg_read(get_sp_reg_id())

    if is64:
        reg_ids = [UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9]
        for i, arg in enumerate(func_args):
            if i < len(reg_ids):
                val = mu.reg_read(reg_ids[i])
                print(f"  arg{i}: 0x{val:X} (reg)")
                if val > 0x1000:
                    dump_pointer_preview(mu, val)
            else:
                off = (i - len(reg_ids)) * 8
                addr = sp + off
                try:
                    v = int.from_bytes(mu.mem_read(addr, 8), "little")
                    print(f"  arg{i}: 0x{v:X} (stack @ 0x{addr:X})")
                    if v > 0x1000:
                        dump_pointer_preview(mu, v)
                except:
                    print(f"  arg{i}: <unreadable>")
    else:
        for i, arg in enumerate(func_args):
            addr = sp + i * 4
            try:
                v = int.from_bytes(mu.mem_read(addr, 4), "little")
                print(f"  arg{i}: 0x{v:X} (stack @ 0x{addr:X})")
                if v > 0x1000:
                    dump_pointer_preview(mu, v)
            except:
                print(f"  arg{i}: <unreadable>")

def dump_return_value(mu):
    if is_64bit():
        r = mu.reg_read(UC_X86_REG_RAX)
        print(f"\n[ret] Return value (RAX): 0x{r:X}")
    else:
        r = mu.reg_read(UC_X86_REG_EAX)
        print(f"\n[ret] Return value (EAX): 0x{r:X}")

def dump_modified_memory(mu):
    if not GLOBAL_WRITES:
        print("\n[buf] No modified global buffers")
        return

    print("\n[buf] Modified global memory regions:")

    regions = {}
    for addr, size, val in GLOBAL_WRITES:
        base = addr & ~0xF
        regions.setdefault(base, []).append((addr, size, val))

    for base, writes in regions.items():
        print(f"  region @ 0x{base:X}:")
        try:
            data = mu.mem_read(base, 64)
            print(f"    dump: {data.hex(' ')}")
        except:
            print("    <unreadable>")

def save_buffer_to_file(mu, addr, size, filename):
    try:
        data = mu.mem_read(addr, size)
        with open(filename, "wb") as f:
            f.write(data)
        print(f"[file] Saved buffer 0x{addr:X} size=0x{size:X} -> {filename}")
    except Exception as e:
        print(f"[file] Failed to save buffer: {e}")


def run_function_once(ea, func_args=None):
    global FUNC_START, FUNC_END, EXEC_TRACE, SIDEEFFECT_WRITES, GLOBAL_WRITES, STEP_COUNTER
    FUNC_START, FUNC_END = get_func_bounds(ea)
    name = get_func_name(ea)
    EXEC_TRACE = []
    SIDEEFFECT_WRITES = []
    GLOBAL_WRITES = []
    STEP_COUNTER = 0

    if func_args is None:
        func_args = FUNC_ARGS_DEFAULT[:]

    print(f"\n[*] Emulating function {name} at 0x{FUNC_START:X} - 0x{FUNC_END:X} (size={FUNC_END-FUNC_START})")
    print(f"    Args: {', '.join(hex(a) for a in func_args)}")

    mu = make_unicorn_with_binary()
    mu.mem_write(in_buf, string)
    is64 = is_64bit()

    init_registers(mu, is64)
    prepare_args_for_call(mu, ea, func_args)
    dump_function_arguments(mu, func_args)


    ip_reg = get_ip_reg_id()
    mu.reg_write(ip_reg, FUNC_START)

    mu.hook_add(UC_HOOK_CODE, hook_code)
    mu.hook_add(
        UC_HOOK_MEM_READ_UNMAPPED
        | UC_HOOK_MEM_WRITE_UNMAPPED
        | UC_HOOK_MEM_FETCH_UNMAPPED,
        hook_mem_invalid,
    )
    mu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, hook_mem_access)

    snap_before = snapshot_state(mu, label=f"{name}_before")

    try:
        mu.emu_start(FUNC_START, FUNC_END)
    except UcError as e:
        print(f"[!] Unicorn error: {e}")

    snap_after = snapshot_state(mu, label=f"{name}_after")

    if is64:
        rax = mu.reg_read(UC_X86_REG_RAX)
        rsp = mu.reg_read(UC_X86_REG_RSP)
        rip = mu.reg_read(UC_X86_REG_RIP)
        print(f"[regs] RAX=0x{rax:X} RSP=0x{rsp:X} RIP=0x{rip:X}")
    else:
        eax = mu.reg_read(UC_X86_REG_EAX)
        esp = mu.reg_read(UC_X86_REG_ESP)
        eip = mu.reg_read(UC_X86_REG_EIP)
        print(f"[regs] EAX=0x{eax:X} ESP=0x{esp:X} EIP=0x{eip:X}")

    print(f"[trace] executed {len(EXEC_TRACE)} instructions")

    dump_return_value(mu)
    dump_modified_memory(mu)

    # Automatically save all modified regions
    for addr, size, val in GLOBAL_WRITES:
        base = addr & ~0xF
        try:
            save_buffer_to_file(mu, base, 64, f"dump_{base:X}.bin")
        except:
            pass



    diff_snapshots(snap_before, snap_after)

    if GLOBAL_WRITES:
        print("[side-effects] Global writes (segments .data/.rdata/.bss etc):")
        for addr, size, val in GLOBAL_WRITES:
            nm = idc.get_name(addr, idc.GN_VISIBLE) or ""
            print(f"  0x{addr:X} ({nm}), size={size}, value=0x{val:X}")
    else:
        print("[side-effects] No global writes detected")

    decoded = mu.mem_read(out_buf, 64)
    print("Encoded buffer:", decoded)

    return mu, snap_before, snap_after


def emulate_selected_function():
    ea = get_func_ea()
    run_function_once(ea)


if __name__ == "__main__":
    emulate_selected_function()


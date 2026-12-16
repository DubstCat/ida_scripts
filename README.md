# IDA Unicorn Function Emulator

An experimental IDA Pro script for emulating the selected x86 or x86-64 function with [Unicorn](https://www.unicorn-engine.org/). It copies the current IDA database's segments into an emulated address space, initializes registers and arguments, and traces execution without running the target function natively.

## Capabilities

- Instruction tracing and memory read/write logging.
- Configurable initial registers, stack, scratch buffers, and function arguments.
- Heuristic stubs for imported functions, with support for custom handlers.
- Execution limited by function boundaries, a return instruction, or a step limit.
- Before/after register snapshots and diffs.
- Return-value inspection, global-write reporting, and binary dumps of modified regions.

## Requirements

- IDA Pro with its Python integration (`idaapi`, `idautils`, `idc`, and `ida_lines` are supplied by IDA).
- Unicorn installed in the same Python environment used by IDA.
- An x86 or x86-64 database with the target function already identified by IDA.

## Installation

1. Install the Python dependency using IDA's Python interpreter:

   ```sh
   python -m pip install -r requirements.txt
   ```

   Alternatively, run `python -m pip install unicorn`. Ensure `import unicorn` succeeds in IDA's Python console.
2. Download or clone this repository somewhere accessible to IDA. No IDA plugin installation is required.

## Basic usage

1. Open the binary in IDA Pro and let auto-analysis finish.
2. Review the configuration at the top of `ida_unicorn_func_emulator.py`, especially `FUNC_ARGS_DEFAULT`, `string`, `in_buf`, and `out_buf`.
3. Place the cursor inside the target function. Press **Alt+F7**, select `ida_unicorn_func_emulator.py`, and run it.

You can instead run it from IDA's Python console:

```python
import ida_unicorn_func_emulator as U
U.emulate_selected_function()
```

If the module is not on IDA's Python path, add the repository directory to `sys.path` first. Set `FUNCTION_NAME` to emulate a named function instead of the function under the cursor. For more control, call `U.run_function_once(ea, func_args=[...])` with an IDA effective address and explicit arguments.

## Configuration

Edit the constants near the top of the script before running it:

| Setting | Purpose |
| --- | --- |
| `FUNCTION_NAME` | Target function name; `None` uses the function under the cursor. |
| `FUNC_ARGS_DEFAULT` | Default argument values passed to the emulated function. |
| `INIT_REGS_32`, `INIT_REGS_64` | Initial general-purpose register values. |
| `STACK_BASE`, `STACK_SIZE` | Emulated stack location and size. |
| `SCRATCH_BUF_ADDR`, `SCRATCH_BUF_SIZE`, `SCRATCH_INIT` | Scratch-memory location, size, and initial contents. |
| `string`, `in_buf`, `out_buf` | Example input bytes and input/output buffer addresses. |
| `PRINT_INSTRUCTION`, `TRACE_EXECUTION`, `LOG_SIDEEFFECTS` | Enable instruction output, address tracing, and write recording. |
| `ENABLE_SNAPSHOTS`, `SNAPSHOT_STACK_RADIUS`, `SNAPSHOT_SCRATCH_RADIUS` | Control snapshots and the amount of captured memory. |
| `STOP_ON_RET`, `MAX_STEPS` | Stop on a return instruction or after the instruction limit. |
| `IMPORT_STUBS` | Custom import handlers, normally populated with `register_import_stub(name, handler)`. |

The argument setup and calling-convention detection are approximate; inspect and adapt them for each target.

## Outputs

Results are printed to IDA's output window: disassembly, memory accesses, import-stub activity, register state and diffs, the return value, and recorded global writes. Each recorded global write also produces a `dump_<address>.bin` file containing a 64-byte preview of the aligned modified region. Dump files are written relative to IDA's current working directory.

`run_function_once()` returns the Unicorn instance and the before/after snapshots for further interactive inspection.

## Limitations and safety

- This is an incomplete, heuristic emulator for analysis and experimentation—not a full process emulator or a substitute for manual verification. Results depend on correct IDA analysis, arguments, memory contents, and calling conventions.
- Imported APIs are not executed. Default stubs fabricate return values and occasional buffer contents based on names; custom stubs may be required for meaningful results.
- Unmapped accesses are handled by lazily mapping zero-filled, readable/writable/executable pages. This can hide invalid accesses and materially change program semantics.
- Only the current function is emulated. Calls, returns, unusual control flow, unsupported instructions, loader state, OS state, and external data can stop execution or make results inaccurate.
- **This is not a sandbox or a security boundary.** The script, import handlers, and IDA itself run natively with your user permissions, and the script writes dump files. Analyze untrusted binaries only in an isolated, disposable analysis environment and follow your organization's malware-handling procedures.

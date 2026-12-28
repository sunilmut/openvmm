# `openvmm_hyperv_dbgext`

A WinDbg extension for debugging the OpenVMM Hyper-V adapter
(`openvmm_hyperv_adapter.dll`) inside `vmms.exe` or `vmcompute.exe`.

The adapter keeps its recent state in passive tables that it exports as
`OPENVMM_HYPERV_DEBUG`: one slot per VM worker and a ring of its last 512
diagnostic messages. The layout is defined in the
`openvmm_hyperv_adapter_debug` crate. The extension only reads target
memory and never runs code in the target, so it works on a live process,
on a non-invasive attach, and on a full dump. It needs no adapter PDB.

## Quick start

```text
cdb -pv -pn vmms.exe            (or attach WinDbg, or open a dump)
.load C:\path\to\openvmm_hyperv_dbgext.dll
!ovmm help
!ovmm
```

`!ovmm` prints a table of live VMs and a list of findings. Each VM number
is a link to its details, and each finding says what to run next.

## Commands

| Command | Shows |
|---|---|
| `!ovmm [-all]` | Live VMs (`-all`: also VMs that are gone), with findings |
| `!ovmm vm <#\|pid:N\|vmid>` | One VM: state, flags, process, operations, paths, heartbeat, findings, last events |
| `!ovmm events [-n N] [-all] [-vm #] [-level error\|warn\|info] [-grep text]` | The diagnostic ring, oldest first |
| `!ovmm diag` | Findings only |
| `!ovmm info` | Address and layout of the tables |
| `!ovmm help` | Usage and examples |

Every command also accepts `-m <module>`, for an adapter loaded under
another name, and `-a <address>`, to use tables at an explicit address
(for example ``-a 7ffa`12345000``).

The findings include:
- operations stuck past their timeout;
- workers that exited while the VM was running;
- failed last operations;
- destroys that do not finish;
- lost guest heartbeats;
- error events;
- exhausted slots;
- slots that outlive every adapter context.

## Examples

```text
!ovmm vm pid:4242                  the VM whose openvmm.exe has PID 4242
!ovmm vm 6f1a                      the VM whose ID starts with 6f1a
!ovmm events -level warn           recent warnings and errors
!ovmm events -vm 2 -grep Shutdown  shutdown messages of slot 2
```

## Notes

- Dumps must include the adapter's data section. Use a full dump
  (`.dump /ma`); small minidumps usually omit it.
- While the target runs, a value can change while the extension reads it.
  Break in for a consistent view.
- Times are UTC. Ages are measured against the target's clock, or against
  the time the dump was written.
- If `!ovmm` cannot find the tables, check that the adapter is loaded
  (`lm m openvmm_hyperv_adapter`), run
  `.reload /f openvmm_hyperv_adapter.dll`, or pass `-a`. Adapters built
  before the debug tables existed do not export them.
- With private symbols, `dx -r2 openvmm_hyperv_adapter!OPENVMM_HYPERV_DEBUG`
  shows the raw tables.

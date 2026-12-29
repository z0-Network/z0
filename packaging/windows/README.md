# Windows notes

`z0d.exe`, the wallets, the voter and the explorer in the Windows archive are console programs.
Quickstart: `packaging/release/QUICKSTART.md`. The desktop wallet brings its own node and needs
none of this.

1. **Data.** Give z0d a data directory the user profile owns, such as
   `$env:LOCALAPPDATA\z0\main` (not `%APPDATA%`, which roams). Windows has no file modes:
   `rpc-token` and `p2p-identity` inherit the ACL of the directory, so for a directory outside the
   profile restrict it first:
   ```
   icacls C:\ProgramData\z0\main /inheritance:r /grant:r "<account>:(OI)(CI)F" "Administrators:(OI)(CI)F"
   ```
2. **Stopping.** z0d handles no console or service signals on Windows. The RPC method `stop` ends
   it cleanly and writes the checkpoint the next start uses. A parent process can start it with
   `--parent-stdin`; z0d then stops when that pipe closes. After Ctrl+C or a killed process the
   next start replays the blocks since the last checkpoint.
3. **Service.** There is no service entry point, so `sc.exe create` with `z0d.exe` does not work.
   To start it at boot, use a Task Scheduler task or a service wrapper that calls `stop`.
4. **Firewall.** Allow the P2P port only; the RPC ports stay on 127.0.0.1:
   ```
   netsh advfirewall firewall add rule name="z0d main" dir=in action=allow protocol=TCP localport=9931 program="C:\Program Files\z0\z0d.exe"
   ```

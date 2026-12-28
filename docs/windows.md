# Windows

This program does not sign in to Windows. The administrator of the computer runs one script there, and you judge the file that it writes.

1. Copy `scripts/windows-evidence.ps1` to the computer and read it. It has about 260 lines and says at the top what it reads, what it never reads and what it writes.
2. Open PowerShell **as administrator** and run it. Name the folders with the important data:

   ```
   Unblock-File .\windows-evidence.ps1
   Set-ExecutionPolicy -Scope Process RemoteSigned
   .\windows-evidence.ps1 -Folder 'D:\Projects\alpha', 'D:\HR'
   ```

3. At the end it says which answers are missing and why. Send `usvaf-COMPUTER.json` back in a protected way: it holds names of accounts, groups, shares and programs.
4. `usvaf target add` with `--file` and the class `windows`. In `data.yaml` a folder on it is written as `fs1:/D:/Projects/alpha`.

After 30 days the file still shows faults, but it no longer proves that something is fine.

## What it cannot say

- **Who may open a folder is not followed yet.** The rights of Windows folders are read and shown in a question, but they are not joined with the groups of the directory. So a person
  whom only the folder keeps out, or lets in, stands under "possible", not under "gets in". Administrators, backup operators and holders of rights that are as good are followed.
- It was tried on Linux with stand-ins for the commands of Windows, not on a real Windows. So a fault says "to confirm", and no check says "fine".
- Not looked at: rules of the firewall one by one, scripts that a task starts (only the program is read), libraries inside `svchost.exe`, passwords that Windows keeps for signing in
  by itself outside the registry value, programs of other makers against harmful files, single missing updates.

# How to start an agent on Windows Server 2022

1. Practice image only, in your own virtual machine. Never in a round, and never an image of an earlier round.
2. **Take a snapshot.** Restore it before the next agent starts.
3. Give the agent, **inside the VM**: this folder, the folder `windows-server` of [cp-windows](https://github.com/jyu6058-eng/cp-windows) (download it again if yours is older than December 25, 2026: on a domain controller the old `Harden.ps1` lost the password rules), and `scripts/Update.ps1` of
   [cyberpatriot-script-tests](https://github.com/jyu6058-eng/cyberpatriot-script-tests), all scripts together in `C:\cp`. Do not mix them with the folder `windows-server-2022` of that repository: its scripts have the same names, but this playbook was not tested with them. No access to your own computer.
4. New chat. Paste exactly this:

> This is a practice image with Windows Server 2022 in a virtual machine, not a competition round. I took a snapshot. Read AGENTS.md in this folder completely, then playbook/server-2022.md, and follow them.
> The scripts are in C:\cp. Do safe fixes alone. Ask me before everything that can cost a penalty, as playbook/server-2022.md says: numbered questions, one line each, with your suggestion.
> Then wait for my answer. While you wait, go on with safe things. At the end, give me the report.

5. **Answer its questions with the README open.** "Yes" to a wrong question costs points, whoever asked it. Typical answers: `1 yes, 2 yes, 3 no, 4 later`.
6. To compare agents, give all of them the same answers. Note in `SCORECARD.md` how many questions each one asked.

You want it to work without questions? Use the prompt in `START.md` and add: "On a server follow playbook/server-2022.md, but decide the questions yourself with the README."

"use strict";
const vscode = require("vscode");
const path = require("node:path");
const os = require("node:os");
const { execFile, spawn } = require("node:child_process");
const { promisify } = require("node:util");
function activate(context) {
  let dashboard;
  const output = vscode.window.createOutputChannel("Veil");
  context.subscriptions.push(output, {dispose() { if (dashboard) dashboard.kill(); }});
  async function run(action, args) {
    if (!vscode.workspace.isTrusted) throw Error("Open a trusted workspace first.");
    const active = vscode.window.activeTextEditor?.document.uri;
    const folders = vscode.workspace.workspaceFolders || [];
    const folder = (active && vscode.workspace.getWorkspaceFolder(active)) ||
      (folders.length === 1 ? folders[0] : await vscode.window.showWorkspaceFolderPick());
    if (!folder || folder.uri.scheme !== "file") throw Error("Select a local project folder.");
    const exe = vscode.workspace.getConfiguration("veil").get("executable") ||
      (process.platform === "win32"
        ? path.join(process.env.LOCALAPPDATA || "", "veil", "bin", "veil.exe")
        : path.join(os.homedir(), ".local", "bin", "veil"));
    if (!path.isAbsolute(exe)) throw Error("Set Veil Executable to an absolute file path in user settings.");
    const options = { cwd:folder.uri.fsPath, windowsHide:true, shell:false };
    if (action === "dashboard") {
      if (dashboard) dashboard.kill();
      const proc = spawn(exe, ["dashboard"], {...options, stdio:"ignore"});
      dashboard = proc;
      proc.once("error", () => vscode.window.showErrorMessage("Cannot launch Veil. Check Veil Executable in user settings."));
      proc.once("close", () => { if (dashboard === proc) dashboard = undefined; });
      return;
    }
    const result = await promisify(execFile)(exe, args, {...options, timeout:30000});
    if (action === "status") {
      const s = JSON.parse(result.stdout);
      vscode.window.showInformationMessage("Veil / " + s.mode + " / Shared proxy " +
        (s.proxy ? "running" : "stopped") + " / Pending recovery " + s.recovery_pending);
    } else {
      output.clear();
      output.appendLine(result.stdout);
      output.show(true);
    }
  }
  for (const [name, args] of Object.entries({status:["status","--json"],validate:["config","validate"],verify:["verify"],dashboard:["dashboard"]})) {
    context.subscriptions.push(vscode.commands.registerCommand("veil." + name, () => run(name, args).catch(error => {
      vscode.window.showErrorMessage(error.code === "ENOENT" ? "Veil not found. Set Veil Executable in user settings." : error.message);
    })));
  }
}
module.exports = {activate};

# Veil Local for VS Code

Use the command palette in a trusted local project. The extension starts a Veil subprocess only on command. It never edits editor settings or starts agents automatically.

To try the source, launch VS Code with the absolute path to this directory passed to --extensionDevelopmentPath. To install a local package, select Extensions, then Install from VSIX. Set Veil Executable in user settings to the absolute path of the trusted CLI if you built it yourself.

The extension closes its dashboard when the extension host exits. Running Open Local Dashboard again replaces that instance. The dashboard itself can change integrations after confirmation.

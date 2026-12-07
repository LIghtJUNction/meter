# Getting started with SSMCP

SSMCP exposes a publisher's MCP services, command-line tools, skills and files as mounted resources. Connect to the host, then choose a tool from the mounts it actually publishes.

## Connect and browse

Sign in on the website and check your connection name. Complete the SSMCP login and mount configuration on the publishing device. The account and mounts pages show your connection details and published resources.

After your MCP client connects to the service's MCP endpoint and completes authorization, start with:

```text
ls /_hosts
read /SKILLS.md
```

Use the device name returned by the service. For a device named `light`:

```text
ls /_hosts/light
```

Follow the paths and parameter schemas returned by the current tools. `/SKILLS.md` explains resource browsing, file operations, tool calls and connection recovery.

## Continue an existing Codex session

A host that publishes p2mcp can expose its harness sessions through that mount. Read the available session details, select the existing session for your project and confirm its current task before continuing.

To start a session, run `p2mcp wrap codex` from the project directory. Keep the session, request and cursor information returned by the tools for subsequent calls.

## Recover a connection

After a disconnect, locate the same device and session again. Use the newly returned context when resuming contextual calls. After a write or command times out, inspect the result before retrying.

## Edit these documents

Any signed-in user can edit or create documents on the website. Markdown headings, lists, code blocks, tables and links are supported. Raw HTML is displayed as text.

Clicking “Commit to GitHub” writes the change directly to the repository and branch configured by the server. The commit message records the signed-in account. If someone has changed the same document, the editor keeps your draft and asks you to check the current version.

The language links switch between language directories. Document names use letters, numbers, hyphens or underscores. Each document can contain up to 64 KiB of text.

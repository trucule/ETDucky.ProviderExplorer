# ET Ducky Provider Explorer

Provider Explorer is a Windows tool for listing, sampling, and learning about
Event Tracing for Windows (ETW) providers. It lists every provider registered
on the host, subscribes to one provider at a time, and explains each event ID,
task, and opcode it receives.

The tool is open source under the [Apache License 2.0](LICENSE). It runs
locally and has no telemetry and no cloud service. The portable build runs
without an installer.

Provider Explorer is built on `Microsoft.Diagnostics.Tracing.TraceEvent`, the
library PerfView uses.

## What it does

The window has three tabs.

- "Providers" lists every ETW provider registered on the host with its GUID,
  keyword count, and level count. The list can be filtered by name or GUID.
- "Sniff" subscribes to one provider for a set duration or until you cancel.
  It counts events by event ID, task, and opcode. A details panel explains
  each value and shows decoded sample payloads.
- "Help" is a primer on ETW concepts (providers, sessions, event IDs, opcodes,
  levels, keywords, channels, and kernel and user-mode providers).

## Why this exists

Provider Explorer explains the values that ETW tools display. Every column has
a tooltip, every selected event has an explanation panel, and the "Help" tab
can be printed. A reader who sees opcode 20 or event ID 7937 gets enough
context to know what the value is.

## Download

Signed Windows executables are published on the [Releases](../../releases)
page in two forms.

`ETDucky.ProviderExplorer.exe` is a portable single-file build. Download it,
open its Properties, tick "Unblock" to clear the mark of the web, and run it.
Nothing is installed. Delete the file to remove it.

`ETDuckyProviderExplorerSetup-<version>.exe` installs the same executable to
`C:\Program Files\ETDucky\ProviderExplorer` with a Start Menu shortcut and a
Programs and Features entry, for deployment tools that expect an installer.
The first line below installs silently and the second uninstalls silently.

```
ETDuckyProviderExplorerSetup-<version>.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-
"C:\Program Files\ETDucky\ProviderExplorer\uninstall\unins000.exe" /VERYSILENT /NORESTART
```

A detection rule can read `DisplayVersion` under
`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{189A5F5C-333F-4127-B632-ADDCBA1072FA}_is1`
in the 64-bit registry view. `SHA256SUMS.txt` on the release has the hash of
each file.

The tool requires Administrator because listing providers through the Trace
Data Helper (TDH) API and creating an ETW session both require it. The
manifest requests elevation, so Windows shows one UAC prompt at launch.

## Build from source

Building requires Windows 10 version 2004 (build 19041) or later and the .NET
10 SDK.

```powershell
git clone https://github.com/trucule/ETDucky.ProviderExplorer.git
cd ETDucky.ProviderExplorer
dotnet build -c Release
```

The build output is in `bin\Release\net10.0-windows10.0.19041\win-x64\`. The
`CopyTraceEventNativeDLLs` target in the csproj copies the native TraceEvent
DLLs into the output folder. Kernel provider sniffs need them.

The command below publishes a self-contained single-file executable.

```powershell
dotnet publish -c Release -r win-x64 --self-contained -p:PublishSingleFile=true
```

Packages are restored in locked mode in CI against the committed
`packages.lock.json` files. A dependency that resolves differently from the
lock file fails the build. Update a lock file by running `dotnet restore` and
committing the result.

## Tests and quality gates

```powershell
dotnet test tests/ETDucky.ProviderExplorer.Tests -c Release
python tools/check-ccn.py
```

The complexity check needs `pip install lizard`. CI runs both commands on
every push and pull request and holds the code to four rules:

- Warnings are errors, at the analyzer level set in the project file.
- No function is above cyclomatic complexity 15.
- The tests pass.
- The mutation score is at least 95 percent.

For the mutation score, Stryker.NET makes small edits to the logic files named
in `tests/ETDucky.ProviderExplorer.Tests/stryker-config.json` and reruns the
tests. An edit that no test notices counts against the score. The CI log names
each one. To run it locally, install the tool with
`dotnet tool install -g dotnet-stryker` and run `dotnet stryker` in the test
project folder.

The window and the live ETW capture code are not mutation tested, because unit
tests cannot reach them.

## Use

### Providers tab

The tab lists every published ETW provider visible to the current process,
sorted by name. Type in the filter box to narrow the list by part of a name or
GUID. Click a row to see the keywords and levels that the provider manifest
declares in the lower pane. "Sniff this provider" sends the selected provider
to the "Sniff" tab.

### Sniff tab

Pick a provider, or arrive from the "Providers" tab, set a duration, and click
"Sniff". The session subscribes with the broadest keyword mask
(`0xFFFFFFFFFFFFFFFF`) at Verbose level, so the counts are the most events the
provider can produce.

The breakdown grid groups events by event ID, task, and opcode and shows the
count for each combination. Click a row to fill the details panel with:

- The event ID and its meaning for this provider.
- The opcode value with a plain-language explanation. Opcodes 0 to 10 use the
  names ETW defines, and opcodes 11 and above are defined by the provider.
- Up to three decoded sample payloads with the fields and values of the event
  as TDH parsed them.

Tick "Continuous" to run until you click Cancel. The details panel updates as
sample payloads arrive.

A kernel provider sniff requires that no other kernel ETW session is running
on the host. That includes the capture engine of the ET Ducky agent, PerfView,
and xperf. Stop the other session first.

### Help tab

The tab covers the ETW concepts the rest of the window refers to, which are
provider, session, event ID, task, opcode (with the full standard opcode
table), level, keyword, channel, and kernel and user-mode providers. The
details panel takes its explanations from the same content.

## Architecture

```
ETDucky.ProviderExplorer/
|-- MainForm.cs                   WinForms window with three tabs
|-- Program.cs                    Entry point
|-- app.manifest                  requireAdministrator
|-- app.ico
|-- Models/
|   |-- ProviderInfo.cs           Name, GUID, keywords, and levels
|   `-- SniffResult.cs            Counts and decoded sample payloads
|-- Services/
|   |-- ProviderEnumerator.cs     Lists every published provider through TDH
|   |-- ProviderSniffer.cs        Timed or continuous subscription, counts, and samples
|   |-- SniffDetailFormatter.cs   Text of the event details panel
|   `-- EtwReference.cs           Glossary of standard opcodes and levels
|-- tests/
|   `-- ETDucky.ProviderExplorer.Tests/  xunit tests and the Stryker configuration
`-- tools/
    `-- check-ccn.py              Complexity gate run by CI
```

The project has no external services. It reads ETW manifests through the local
TDH API, subscribes to providers through `TraceEventSession`, and writes
nothing to disk.

## Caveats

- Windows only. ETW is a Windows subsystem.
- Administrator required. Without elevation the provider list is empty and
  every sniff fails with "Access denied".
- Only one tool at a time can sniff kernel providers. While the ET Ducky agent
  or another tool holds the kernel logger, a kernel provider sniff fails.
- The sniffer enables a provider with the broadest keyword mask at Verbose
  level. The counts are an upper bound. A production subscription with a
  narrow mask receives fewer events.

## Relationship to ET Ducky

ET Ducky (https://etducky.com) is a commercial endpoint management platform.
Its agent uses ETW on Windows and eBPF on Linux for continuous kernel
observability across a fleet, with AI-assisted diagnosis. Provider Explorer is
the standalone version of the provider catalog, the sniffer, and the manifest
decoder, with the explanations added. The agent uses a similar sniffer to
measure the event volume of a provider. The two are independent repositories.

## License

[Apache License 2.0](LICENSE). Free for any use, commercial or otherwise, with
a patent grant and trademark protection. See LICENSE for the full terms.

## Contributing

Pull requests are welcome. The codebase is small, with one form and a few
service classes. A change to what the user sees on screen should add an entry
to the Caveats section of this README.

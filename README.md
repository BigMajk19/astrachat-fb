# astrachat-fb

The Messenger helper of AstraChat: a small program that connects to Facebook Messenger with the session of the
facebook.com account the owner signed in to in AstraChat's Messenger panel, and talks to AstraChat over its standard
input and output, one JSON object per line. The protocol is described at the top of `main.go`.

- Licence: AGPL-3.0 (`LICENSE`), because it is built with mautrix-meta (AGPL-3.0), whatsmeow (MPL-2.0) and
  `go.mau.fi/libsignal` (GPL-3.0). AstraChat is a separate, closed program that only starts this one (ADR 0006 in the
  AstraChat repository).
- The facebook.com cookies come from AstraChat over stdin (AstraChat keeps them in the system's secret store). The
  helper never writes them to disk; when Facebook refreshes them it sends the new ones back over stdout.
- Secure (end-to-end encrypted) chats use a linked device. Its keys are kept in an SQLite file encrypted with Adiantum
  (`ncruces/go-sqlite3`, pure Go, no cgo). The key comes from AstraChat over stdin.
- The helper writes nothing to logs or stderr: message content never leaves the pipe.
- Unofficial: Meta may lock or block accounts that use unofficial clients. AstraChat marks Messenger as beta.

## Build

```powershell
tools/Build-MessengerHelper.ps1   # in the AstraChat repository; writes helpers/messenger/bin/astrachat-fb.exe
```

or directly, with the Go version named in `go.mod`:

```powershell
go build -trimpath -ldflags "-s -w" -o bin/astrachat-fb.exe .
```

`go.mod` replaces `github.com/imroc/req/v3` with Beeper's fork, as mautrix-meta does.

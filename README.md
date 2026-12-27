# codemask

Reversible secret masking CLI for LLM code workflows. Replaces API keys, database URLs, private keys, and local user paths with format-compatible tokens before sharing code with an LLM, then restores original values from a local session file.

Zero runtime dependencies. Requires Node.js 18+.

## Install & Run

This package is not published on npm. Install from GitHub or run locally:

```bash
git clone https://github.com/IlhamXkyo/codemask.git
cd codemask
npm link
```

Or run without linking:

```bash
node bin/codemask.js --help
```

## Example

Input (`src/server.ts`):

```ts
const OPENAI_KEY = "sk-proj-abc12345678901234567890123456789012345678";
const REDIS_URL = "redis://admin:secretpass123@cache.internal:6379/0";
const LOCAL_DIR = "C:\\Users\\alice\\workspace\\app";
```

Mask and unmask:

```bash
export CODEMASK_PASSPHRASE="choose-a-strong-passphrase"
codemask mask src/server.ts -o prompt.ts
codemask unmask prompt.ts -o src/server.ts --strict
codemask clean
```

`codemask mask` keeps the URI scheme for database connection strings (for example `redis://user_<hash>:pass_<hash>@cluster_<hash>.internal/appdb`), and `--strict` exits with code `1` if any placeholder remains unresolved.

## Commands

| Command | Description |
| :--- | :--- |
| `mask [file]` | Replace secrets with reversible placeholders |
| `unmask [file]` | Restore original secrets from the session mapping |
| `scan [file]` | Audit input for unmasked secrets (exits `1` if found) |
| `inspect` | List session tokens (masked by default; pass `--reveal` to print originals) |
| `clean` | Delete the session file |

Options: `-i/--in-place`, `-s/--session <path>`, `-o/--out <path>`, `-p/--passphrase <val>`, `--reveal`, `--strict`, `--stats`, `-h/--help`, `-v/--version`.

Prefer setting `CODEMASK_PASSPHRASE` in the environment instead of passing `--passphrase` on the command line, since CLI arguments can appear in shell history and process listings.

## Security Behavior

- If an existing session file is encrypted or corrupted and cannot be read with the supplied passphrase, `mask` aborts with a non-zero exit code instead of overwriting the file.
- When a passphrase is supplied, sessions are encrypted using AES-256-GCM with `scrypt` key derivation (16-byte random salt, 12-byte random IV).

## Tests

```bash
npm test
```

## Limitations

- Without `--passphrase` or `CODEMASK_PASSPHRASE`, `.codemask-session.json` is written as plaintext JSON. Always add it to `.gitignore` or remove it with `codemask clean`.
- File mode `0o600` is enforced on POSIX systems only; Windows NTFS ignores POSIX permission bits.
- Detection uses regexes and Shannon entropy heuristics. Generic high-entropy string assignments can trigger false positives, and custom secret formats without a known prefix may be missed.
- This tool does not replace secret managers, environment injection, or commit-history cleanup tools.

## License

MIT. See [LICENSE](LICENSE).

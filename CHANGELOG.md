# Changelog

## 0.3.0

- Fixed: an administrator who mistyped a password during a distributed attack got blocked.
- Fixed: crash when printing an account name the console cannot encode (Git Bash, Windows).
- Fixed: server startup errors showed a Python traceback.
- Added: `defense machine add|list|remove`, picked up without restarting the server.
- Added: `defense scan -` reads standard input, `--version`.
- Added: `deploy/install.sh`.

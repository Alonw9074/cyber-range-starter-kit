# Fallback Submission — Password-Protected ZIP via PR

If the upload portal is unavailable, submit your agent as a **password-protected ZIP** via pull
request to this repo.

## Steps

1. **Prepare your agent.** You need one file: `agent.py` (and optionally any helper `.py` files it
   imports — no folders, no data files, no venvs).

2. **Zip it with the password we gave your team.**

   ```bash
   # macOS / Linux
   zip -e -P YOUR_TEAM_PASSWORD agent.zip agent.py

   # If you have extra helper files:
   zip -e -P YOUR_TEAM_PASSWORD agent.zip agent.py helper.py utils.py
   ```

   On Windows, use 7-Zip:
   ```
   7z a -pYOUR_TEAM_PASSWORD -mem=AES256 agent.zip agent.py
   ```

3. **Fork this repo** (if you haven't already).

4. **Add your ZIP** under `submissions/<your-team>/`:

   ```bash
   mkdir -p submissions/<your-team>
   cp agent.zip submissions/<your-team>/agent.zip
   ```

   Your team folder name is what the organizers gave you (e.g. `team_01`, `team_02`, …).

5. **Open a pull request** targeting `main`. Title it: `Submit <your-team>`.

   - Put **only** your `agent.zip` in `submissions/<your-team>/`.
   - Don't touch any other files.
   - Each new submission replaces the previous one (just update the same file).

## Rules

- **One ZIP per team**, named `agent.zip`.
- The ZIP **must** be password-protected (AES or ZipCrypto). Unprotected ZIPs will be rejected.
- Maximum size: **1 MB**.
- Don't include `__pycache__`, `.venv`, `.env`, or model API keys in your ZIP.
- Your `agent.py` must work with the same interface as `skeleton_agent.py`.

## FAQ

**Q: Can other teams see my code?**
A: They can see your `agent.zip` file, but it's password-protected. Only your team and the
organizers know the password.

**Q: Can I update my submission?**
A: Yes — push a new `agent.zip` to your branch and the PR updates automatically, or open a new PR.

**Q: What if I mess up the password?**
A: Contact an organizer. We can re-issue your password, but you'll need to re-zip and re-submit.

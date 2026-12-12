# Build 01 release instructions

From the parent directory of your clean clone, extract the ZIP to a separate directory. Then:

```bash
cd FirstHackBox
git switch main
git pull --ff-only origin main
git status --short
# Stop if there are uncommitted changes.
rsync -av --exclude=.git --exclude=node_modules ../FirstHackBox-build01/ ./
npm ci
npm test
npm run build
git add -A
git diff --cached --stat
git diff --cached --check
git commit -m "feat: establish FirstHackBox v2 foundation"
git push origin main
```

GitHub Pages should continue using the gh-pages branch. Check the Actions run after pushing. No automatic source commits are configured. Subsequent releases require actual reviewed changes. Run `npm run dev` for local preview.

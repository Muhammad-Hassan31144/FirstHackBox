# FirstHackBox

**A searchable command reference for security analysts, system administrators, and students.**

Search **671 references across 16 sections**, including Linux, Windows, Active Directory, cloud platforms, containers, and forensics. Save the commands you use together, add notes, and share the collection with a teammate as Markdown or JSON.

**[Open FirstHackBox](https://muhammad-hassan31144.github.io/FirstHackBox/)** · [Try a log review](#try-a-log-review) · [Run locally](#run-locally) · [Report an issue](https://github.com/Muhammad-Hassan31144/FirstHackBox/issues)

[![FirstHackBox showing six forensic references, with Boot history and Recent warning logs bookmarked](docs/images/firsthackbox.png)](https://muhammad-hassan31144.github.io/FirstHackBox/)

## Try a log review

When reviewing a reboot, you might want the boot history and recent system warnings side by side. Here’s how to save both for your next review.

1. [Open the app](https://muhammad-hassan31144.github.io/FirstHackBox/) and press **Ctrl+K** or **⌘K** to focus search.
2. Enter `os:forensics tool:journalctl`. You’ll see **Boot history** and **Recent warning logs**.
3. Star both cards. On **Recent warning logs**, open **Usage, customization & notes** and add a personal note such as “Compare with the previous boot.”
4. Close the dialog, open **Bookmarks**, and select **Markdown**. The downloaded `firsthackbox.md` includes your bookmarked references and their notes.

For a separate checklist per project, create a **New collection** in the sidebar. Open a card’s details and tick the collection name to add it.

## Search the library

Search spans all 16 sections, even when you’re browsing a collection. Each term must match, and capitalization doesn’t matter. Press **Esc** to clear the query.

| Search | What you’ll find |
| --- | --- |
| `os:linux filesystem` | Disk usage, mount points, and filesystem statistics |
| `os:windows category:awareness` | System details, processor information, and time zone |
| `category:auditing` | PostgreSQL logging settings |
| `tool:journalctl` | Boot history and recent warnings |

The `os:` filter uses the library section, including topics such as `forensics` and cloud platforms such as `aws`, `azure`, and `gcp`. Use `tool:` for a utility and `category:` for a task. Plain text also matches command syntax, descriptions, examples, and tags.

## What gets saved

- **In your browser** — Bookmarks, collections, personal notes, and up to 50 recently copied reference IDs live in this browser’s local storage. Clearing site data removes them.
- **On your clipboard** — Edit a temporary copy in a card’s details before copying it. The library and exports keep the original command.
- **In a download** — Markdown and JSON include the entire current result set across all pages, along with personal notes. Open a collection before exporting to limit the file to that collection.

> [!IMPORTANT]
> Notes are stored unencrypted. Keep credentials and sensitive client data out of them, and review exports before sharing.

FirstHackBox displays and copies text. It never runs commands. Some entries include links to official documentation or warnings about older syntax. Check compatibility, permissions, and side effects before using a command in an authorized environment.

## Run locally

Use **Node.js 22** and npm. The app runs entirely in the browser and requires no backend, database, or API keys.

```sh
git clone https://github.com/Muhammad-Hassan31144/FirstHackBox.git
cd FirstHackBox
npm ci
npm run dev
```

Open the local URL printed by Vite, usually [http://localhost:5173](http://localhost:5173).

| Command | Purpose |
| --- | --- |
| `npm test` | Check reference data, search filters, bookmarks, and Markdown formatting |
| `npm run build` | Build the static site in `dist/` |
| `npm run preview` | Serve the production build locally |

## How it works

The [React 18 app](src/App.jsx) renders the library and manages browser state. The [data module](src/data/index.js) combines the reference files and preserves stable IDs so bookmarks keep pointing to the same entries. The [search and export helpers](src/utils/reference.js) handle filtering and Markdown formatting in the browser.

Vite 6 builds the app with Tailwind CSS 4. [GitHub Actions](.github/workflows/deploy.yml) runs the tests and build, then publishes successful builds from `main` to GitHub Pages.

## Contribute a correction

Found outdated syntax or a missing prerequisite? [Open an issue](https://github.com/Muhammad-Hassan31144/FirstHackBox/issues) with the card title, platform, tool version, and a link to the relevant documentation. For a pull request, preserve the entry’s ID and run `npm test` and `npm run build`.

The tests check data structure and application behavior. They do not run the commands in the library.

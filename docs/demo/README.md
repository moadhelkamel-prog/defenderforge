# Static demo (GitHub Pages)

`index.html` in this directory is a static snapshot of the
DefenderForge dashboard rendered from the bundled **synthetic** demo
dataset (@contoso.example users, RFC 5737 IPs). It needs no server:
open the file in a browser, or publish it with GitHub Pages.

Regenerate it after changing the demo data or dashboard:

```bash
python -m defenderforge export-demo            # writes docs/demo/index.html
python -m defenderforge export-demo --lang fr  # French UI labels
```

## Enabling GitHub Pages

The workflow `.github/workflows/pages.yml` deploys this directory,
but Pages must be enabled once in the repository settings:

**Settings → Pages → Build and deployment → Source: GitHub Actions**

Until that is set, the workflow will fail at the deploy step; the
static file itself works locally either way. Note the `?lang=fr|en`
toggle links only take effect on the live dashboard server — the
static snapshot is rendered in one language at export time.

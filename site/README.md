# shi.saluca.com

The shi-agent page: one static HTML file with its images, served by an assets-only Cloudflare Worker
(the agi.saluca.com pattern). The draft, research and earlier iterations live outside the repository.

- `public/`: exactly what is served. Every image in `public/img` is used by the page.
- `src/index.js`: stamps `charset=utf-8` on HTML and adds security headers. Its CSP allows only the
  page's own inline scripts, pinned by SHA-256, plus Cloudflare Web Analytics, which the saluca.com zone injects.
- `check_site.py`: run before every deploy. It fails if a script changed without its hash, an image
  is missing or unused, the share tags are not absolute, or a dash crept in.
- `wrangler.toml`: worker `shi-saluca`, custom domain `shi.saluca.com` (Cloudflare creates the DNS
  record and certificate on first deploy). No workers.dev address.

Deploying is Cristian's decision each time. Credential: GSM `cloudflare-workers-deploy-token`, put in
`CLOUDFLARE_API_TOKEN` at call time; never wrangler's OAuth login.

```
python check_site.py
wrangler deploy
```

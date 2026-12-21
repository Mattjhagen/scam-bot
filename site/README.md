# packieai.help static site

This folder is the rebuilt public landing page for **https://packieai.help/**.

It is a plain static site with no build step:

- `index.html`
- `style.css`
- `script.js`
- `assets/favicon.svg`
- `CNAME` (`packieai.help`)

## Publish

The live domain is hosted by GitHub Pages from `Mattjhagen/PackieAIStatic` (`master` branch). Copy the files in this folder to the root of that repository, commit, and push. GitHub Pages then serves the new page at `https://packieai.help/`.

You can also preview locally from this folder:

```bash
python3 -m http.server 8080
# open http://localhost:8080/
```

## Live feed

- The public **Live feed** section (`#live-feed`) fetches `GET https://scam.packieai.help/api/public/showcase` and renders it in `script.js`.
- Only conversations approved by an administrator in the dashboard appear. Approving is a manual admin action; nothing is auto-published.
- Phone numbers are removed on the server before storage and again in the browser before rendering. Do not add a phone number or `tel:` link to this site.
- The feed also hides private records: conversation IDs, contact IDs, case IDs, handles, IP addresses, tracked links and raw indicators.

## Notes

- Do not publish any research or personal phone number on this site. Scammers can search and index the page and learn that a number is not a real person.
- The old site's Impact verification meta/script and Intervo chat widget are kept so existing integrations do not break.
- Reports are described as prepared for human review. PackieAI does not claim to submit reports automatically.
- No invented statistics, testimonials, or partner logos are used.

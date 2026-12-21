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

## Notes

- The old site's demo number `(402) 532-4053` and its existing `tel:` link are kept. Update them if the demo line changed.
- The old site's Impact verification meta/script and Intervo chat widget are kept so existing integrations do not break.
- Reports are described as prepared for human review. PackieAI does not claim to submit reports automatically.
- No invented statistics, testimonials, or partner logos are used.

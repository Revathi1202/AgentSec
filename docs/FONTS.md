# Fonts

The website uses one font: **Google Sans**.

The repo has no font files. The site loads Google Sans with `next/font/google`, which downloads the font when the site is built and serves it from the site itself (`src/app/layout.js`).

## Get the font

- Google Fonts page: https://fonts.google.com/specimen/Google+Sans
- Download it from that page ("Get font" → "Download all") to install it for Word, PowerPoint, Keynote or Figma.

## Use it on a web page

```html
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Google+Sans:ital,wght@0,400..700;1,400..700&display=swap" rel="stylesheet">
```

```css
font-family: "Google Sans", system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
```

## Weights

Google Sans has weights 400 to 700. The site uses 400 (Regular), 500 (Medium), 600 (SemiBold) and 700 (Bold), in normal and italic.

## Fallback (when Google Sans is not available, e.g. email)

`system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif`

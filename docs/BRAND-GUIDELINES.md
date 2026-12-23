# GenAI Protos Brand Guidelines

These rules come from the live website code (`gp_website_v2`). Use them for documents, slides and emails. Anything unclear is listed in **Open questions** at the end.

Tagline used on the site and in emails: **"Get started with AI. Experiment fast. Invest with clarity."**

---

## 1. Logo

The logo is the word **genai protos** in lowercase, in dark charcoal `#2B2828`. The "o" in "protos" is replaced by the blue brand shape in `#1F5BF0`. The icon is that same blue shape on its own.

There are **no SVG logos** in the repo. Only PNG files exist.

### Current logo files (`assets/logos/`)

| File | What it is | Size (px) | Background | Used on the site? |
|---|---|---|---|---|
| `genai_protos_logo.png` | Full logo, colour | 1280 × 232 | Transparent | **Yes.** Navbar, footer, both emails, SEO data |
| `genai_protos_logo-white.png` | Full logo, all white | 2500 × 625 | Transparent | No |
| `genai_protos_logo-whiteBackground-trimmed.png` | Full logo, colour | 1280 × 232 | Solid white | No |
| `genai_protos_logo-whiteBackground.png` | Full logo, colour, centred on a square | 6250 × 6250 | Solid white | No |
| `icon.png` | Icon only, blue, with wide padding | 6250 × 6250 | Transparent | No |
| `icon-white.png` | Icon only, white | 625 × 625 | Transparent | No |
| `genai_protos_icon-whiteBackground.png` | Icon only, blue, centred on a square | 6250 × 6250 | Solid white | No |
| `favicon.png` | Icon only, blue, tight crop | 512 × 512 | Transparent | **Yes.** Browser tab icon and Apple touch icon |

Old versions are in `assets/logos/outdated/`. Do not use them. This includes a blue and dark half-ring icon that is still in `public/favicon.ico` and `src/app/icon.png` (see Open questions).

### Which version to use

- **Light background:** `genai_protos_logo.png` (colour).
- **Dark background:** an all-white logo. The site footer makes the colour logo white with a CSS filter. For documents, use `genai_protos_logo-white.png`.
- **Small square spaces (avatars, app icons):** `favicon.png`, or `icon-white.png` on dark backgrounds.

### Sizes used on the site

| Place | Logo height / width |
|---|---|
| Navbar | 24 px high (mobile), 28 px (tablet), 32 px (desktop) |
| Footer (dark navy) | 144 px wide, 160 px on desktop, shown in white |
| Emails | 180 × 33 px, centred |

### Space around the logo

There is no set clear-space rule in the code. What the site does:

- Navbar: the logo sits in a white bar with 8–10 px padding above and below and 16–24 px at the sides.
- Emails: the logo sits in a white strip with 32 px padding above and below and 40 px at the sides, then a 1 px grey line below (`#E5E7EB`).

Do not stretch, recolour or add effects to the logo.

---

## 2. Colours

### Core brand colours (defined as theme variables in `src/app/globals.css`)

| Name | Hex | Where it is used |
|---|---|---|
| **Primary Blue** | `#1F5BF0` | Main buttons, links, active states, icon tiles, focus rings, logo shape |
| **Charcoal (Text)** | `#2B2828` | Main text colour, logo wordmark |
| **Navy** | `#0B1B29` | Footer, stats band, active navbar tab, dark buttons in the menu |
| **Page Background** | `#F7FAFF` | Background of every page |
| **White (Card)** | `#FFFFFF` | Cards, pop-ups, navbar, form panels |
| **Muted Text** | `#605C5C` | Secondary text, descriptions |
| **Secondary** | `#D9E6FF` | Secondary button background (text in Primary Blue) |
| **Muted** | `#E0ECFF` | Light fill, hover background on outline/ghost buttons |
| **Accent** | `#D4E3FF` | Light blue highlight (text in Primary Blue) |
| **Border** | `#C7DAFF` | Default border and form input border |

### Supporting colours used in components

These come from Tailwind's built-in palette. Hex values are close matches (Tailwind v4 defines them in a different colour format).

| Name | Hex (approx.) | Where it is used |
|---|---|---|
| Slate 50 | `#F8FAFC` | Light card and input fills |
| Slate 100 | `#F1F5F9` | Thin dividers inside cards |
| Slate 200 | `#E2E8F0` | **Most used card border** |
| Slate 300 | `#CBD5E1` | Hover borders, footer body text |
| Slate 400 | `#94A3B8` | Footer links, placeholder text, small icons |
| Slate 500 / 600 | `#64748B` / `#475569` | Secondary text in navbar menus and forms |
| Slate 900 | `#0F172A` | Headings inside menus and forms |
| Light blue tint | `#EEF3FE`, `#F7FAFE` | Section background gradients |
| Blue 400 | `#60A5FA` | Link colour on the dark footer ("Let's Explore Your Idea") |

### Status colours

The theme has no status colours. The contact form uses:

| Status | Background | Text / icon | Border |
|---|---|---|---|
| Success | `#D1FAE5` (emerald 100) | `#059669` (emerald 600) | — |
| Error | `#FEF2F2` (red 50) | `#B91C1C` (red 700) | `#FECACA` (red 200) |
| Required field mark (*) | — | Blue 600 (`#2563EB` approx.) | — |

### Email colours (`src/components/emails/`)

| Name | Hex | Where it is used |
|---|---|---|
| Email Navy | `#0A2A45` | Header band, bullets, links |
| Email Navy (gradient end) | `#1A3A55` | Notification email header gradient |
| Email page background | `#F5F5F5` / `#F0F4F8` | Behind the email card |
| Info box | `#F0F9FF` fill, `#BAE6FD` border | "What happens next" list |
| Bright blue bullet | `#40B2FF` | Notification email bullets |
| Grey text | `#111827`, `#4B5563`, `#6B7280`, `#9CA3AF` | Headings, body, captions, legal text |

---

## 3. Typography

### Font

- **Google Sans**, from Google Fonts. The site loads it with `next/font/google` and serves it from its own domain. The repo has no font files.
- Weights used: **400 Regular, 500 Medium, 600 SemiBold, 700 Bold**. Italic is loaded too.
- Fallback: `system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif`.
- Emails do not use Google Sans. They use `-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif`.
- Code snippets in blog posts use the browser's default monospace font.

Font links and install steps: `assets/fonts/FONTS.md`.

### Type sizes (website)

| Use | Size (mobile → desktop) | Weight | Other |
|---|---|---|---|
| Page title (H1) | 36 px → 48 px | Bold 700 | Tight letter spacing, line height 1.1–1.15 |
| Section title (H2) | 30 px → 36 px | Bold 700 | Tight letter spacing |
| Card title (H3) | 18–24 px | Bold 700 or SemiBold 600 | Line height ~1.375 |
| Body text | 18 px (most common), sometimes 16 px | Regular 400 | Line height 1.625 |
| Small text / meta (dates, authors) | 14 px | Regular or Medium | Grey (Slate 500) |
| Eyebrow label (above titles) | 12–14 px | SemiBold 600 | UPPERCASE, wide letter spacing, Muted Text or Primary Blue |
| Buttons | 16 px | SemiBold 600 | — |
| Big numbers (stats band) | 36 px → 48 px | Bold 700 | White on navy |

### Type sizes (emails)

| Use | Size | Weight |
|---|---|---|
| Header title | 28 px | 600–700 |
| Section title | 18–20 px | 600 |
| Body | 15–16 px | 400 |
| Small / captions | 12–14 px | 400 |
| Legal / copyright | 11–12 px | 400 |

---

## 4. Spacing and layout

- **Spacing scale:** Tailwind's 4 px steps (4, 8, 12, 16, 20, 24, 32, 40, 48, 64, 80 px).
- **Section padding (top and bottom):** 48 px on mobile, 64–80 px on desktop.
- **Page side margins:** 16 px on mobile, 32 px from tablet up.
- **Card padding:** 24–32 px.
- **Gap between cards:** 24 px.

### Max content widths

| Use | Width |
|---|---|
| Main page content, navbar, footer | 1280 px |
| Hero text and hero image | 1024 px |
| Centred intro text under section titles | 672–768 px |
| Emails | 600 px |

### Border radius

- The theme sets almost every corner to **2 px**, so boxes, cards, buttons and inputs look nearly square. This includes classes that would normally be rounder (`rounded-xl`, `rounded-2xl`).
- **Fully round** is used for pills, tags, avatars and soft background glows.
- Exceptions: service icon tiles use **8 px**. Email cards and boxes use **8 px**.

### Shadows

- Cards have **no shadow** by default, just a 1 px border. Service cards lift 4 px on hover and get a soft large shadow with a slight blue tint.
- Navbar: a soft medium shadow, a white background at 80–90% opacity and a background blur.
- Dropdown menu: a very large, very soft shadow.
- Emails: `0 2px 8px rgba(0,0,0,0.08)` around the email card.

---

## 5. UI elements

### Buttons

| Type | Look | Hover |
|---|---|---|
| **Primary** | Primary Blue `#1F5BF0` background, white text, SemiBold, 2 px corners, 24 × 12 px padding, often with a → arrow | Slightly lighter blue (90%); arrow moves right |
| **Secondary / outline** | White background, 1 px border, Charcoal text | Light grey or light blue fill |
| **Dark** (used in the menu) | Navy `#0B1B29`, white text | Turns Primary Blue |
| **Text link button** | Primary Blue text, Bold, with → arrow | 80% colour or underline |

- Pressed: the button shrinks slightly or moves 1 px down.
- Disabled: 50% opacity.
- Keyboard focus: a Primary Blue ring.
- Main call-to-action text across the site: **"Let's Explore Your Idea"**.

### Cards

- White background, 1 px Slate 200 border, 2 px corners, no shadow.
- Hover: the border turns Primary Blue at 30–40% and the title turns Primary Blue. Images zoom in slightly.
- Blog and case study cards have an image at the top in a 16:10 ratio.
- Tags inside cards: Slate 50 fill, Primary Blue text, 14 px Medium.

### Links

- In body text: Primary Blue. They underline on hover, or are always underlined in blog content.
- On dark backgrounds (footer): Slate 400 text that turns white on hover. The call-to-action link is Blue 400 `#60A5FA`.

### Icons

- Service icon tile: 64 × 64 px, Primary Blue fill, white icon, 8 px corners.
- Navbar menu icon tile: 40 × 40 px, light grey fill. It turns Navy on hover and Primary Blue when selected.
- Social icons (footer): 36 × 36 px squares, 5% white fill, thin white outline.

### Dividers

- 1 px lines in Slate 100–200 on light backgrounds.
- White at 10% on dark backgrounds.
- Vertical 1 px dividers at white 20% between footer legal links.
- A thin gradient line (transparent → Primary Blue → transparent) is used as an accent.

### Form fields

- Slate 50 fill, 1 px Slate 200 border, 18 px text, 16 × 12 px padding.
- On focus: white fill, blue border and a soft blue glow.

---

## 6. Images and icons

- **Icon set:** [Lucide](https://lucide.dev) (`lucide-react`), outline style. Used at 16–20 px inline and 32 px in service tiles, with a stroke width of 1.75–2. Common icons: ArrowRight, ChevronDown, CheckCircle2, Layers, Sparkles, ShieldCheck, Cpu, Mail.
- **Social icons** (LinkedIn, Medium, X, Instagram, YouTube) are hand-written SVGs in `Footer.jsx`, drawn in one colour.
- **Image style:** clean, flat diagrams and illustrations on white or very light blue. They use thin light-blue borders, Lucide-style outline icons and Primary Blue highlights. Examples: `public/homepage/heroSectionImage.png`, `public/servicesSectionImages/*.png`.
- **Social share images** (`public/OG-Images/`): 1200 × 630 px. Pale blue-white background, a soft lilac-blue wave at the bottom, and the headline in Charcoal with key words in Primary Blue.
- **Background gradients:**
  - Hero and CTA: top to bottom, very light blue → white → very light blue.
  - Contact section: light grey-blue → `#F7FAFE` → `#EEF3FE`.
  - Soft blurred circles of Primary Blue (5%), Blue 400 (10%) and Indigo 400 (10%) behind hero and CTA sections.
  - Card image placeholders: Primary Blue 5% → Slate 50 → Primary Blue 10% (diagonal).
- **Background pattern:** components use a `bg-grid-pattern` class, but it is not defined anywhere, so no pattern shows (see Open questions).

---

## 7. Dark mode

The site has **no dark mode**. There are no dark theme colours and no dark-mode switch. The button component includes `dark:` styles from the shadcn/ui template, but they never turn on.

The site does use dark **sections** in light mode: the footer and the stats band use Navy `#0B1B29` with white and Slate 300–400 text.

---

## 8. Open questions

1. **Two different navys.** The website uses `#0B1B29`. The emails use `#0A2A45` (and `#1A3A55` in a gradient). Which is the brand navy?
2. **Off-brand blues.** The homepage hero buttons use Tailwind Blue 600 (about `#2563EB`), not Primary Blue `#1F5BF0`. Diagrams also use `#3B82F6` and `#60A5FA`. The About page uses `#1E5BF0`, one digit off from `#1F5BF0`, which looks like a typo.
3. **Old favicon still in the repo.** The layout points to the new `logo/favicon.png`. But `src/app/icon.png` and `public/favicon.ico` are both the **old** half-blue, half-dark ring icon. Next.js adds `app/icon.png` automatically, so some browsers may show the old icon.
4. **No vector logo.** Only PNGs exist. An SVG (or PDF/EPS) master is needed for print and large slides.
5. **White logo files are unused.** `genai_protos_logo-white.png` and `icon-white.png` exist, but the footer makes the colour logo white with a CSS filter instead. Which file is the official white logo?
6. **No clear-space or minimum-size rule** for the logo is defined anywhere.
7. **Logo name vs written name.** The logo is lowercase ("genai protos"), while text uses "GenAI Protos". Confirm that this is intended.
8. **Fonts in emails.** Emails use system fonts, not Google Sans. Is that deliberate (for email client support)?
9. **Unreadable email title.** The notification email header title is `#20261F` (near black) on a dark navy gradient. Its subtitle is `#979797`.
10. **Styles that do nothing.** These class names are used but never defined, so they have no effect:
    - `text-md` (36 uses). That text falls back to 16 px.
    - `bg-grid-pattern` (31 uses). No grid pattern appears.
    - `container-page` (44 uses).
    - `text-primary-dark`.
    - The `destructive` (error) colour.
11. **Corner radius.** The theme forces 2 px corners everywhere. But icon tiles and emails use 8 px, and some tags are fully round. Is the "nearly square" look the rule?
12. **Text colours vary.** The theme text colours are Charcoal `#2B2828` and Muted `#605C5C`. Many components use Tailwind slate greys instead (Slate 500–900), which are cooler in tone.
13. **Extra accent colours.** Services and home content use indigo, purple, sky, emerald and teal gradients. Are these part of the brand palette or one-off decoration?
14. **Weight 800.** `font-extrabold` (800) is used twice, but Google Sans only goes up to 700, so it shows as Bold.
15. **No official status colours.** Success (emerald) and error (red) come from Tailwind defaults, not the brand theme.

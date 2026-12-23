/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        brand: {
          blue: "#1F5BF0",
          charcoal: "#2B2828",
          navy: "#0B1B29",
          bg: "#F7FAFF",
          mutedText: "#605C5C",
          secondary: "#D9E6FF",
          muted: "#E0ECFF",
          accent: "#D4E3FF",
          border: "#C7DAFF",
        },
      },
      fontFamily: {
        sans: [
          '"Google Sans"',
          "system-ui",
          "-apple-system",
          "BlinkMacSystemFont",
          '"Segoe UI"',
          "Roboto",
          "sans-serif",
        ],
      },
      borderRadius: {
        DEFAULT: "2px",
        sm: "2px",
        md: "2px",
        lg: "2px",
        xl: "2px",
        "2xl": "2px",
        tile: "8px",
      },
    },
  },
  plugins: [],
};

import type { Config } from "tailwindcss";

const config: Config = {
  darkMode: ["class", '[data-theme="dark"]'],
  content: [
    "./src/pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/components/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      fontFamily: {
        sans: ["var(--font-inter)", "Inter", "system-ui", "sans-serif"],
      },
      colors: {
        bg: "var(--bg)",
        surface: "var(--surface)",
        elevated: "var(--elevated)",
        ink: "var(--ink)",
        secondary: "var(--secondary)",
        muted: "var(--muted)",
        border: "var(--border)",
        soft: "var(--soft)",
        primary: "var(--primary)",
        focus: "var(--focus)",
        tint: "var(--tint)",
        pale: "var(--pale)",
        blue: "var(--blue)",
        mint: "var(--mint)",
        danger: "var(--red)",
        amber: "var(--amber)",
        orange: "var(--orange)",
        success: "var(--success)",
      },
      boxShadow: {
        card: "var(--shadow)",
      },
      borderRadius: {
        card: "14px",
      },
    },
  },
  plugins: [],
};

export default config;

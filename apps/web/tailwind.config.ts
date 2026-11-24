import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./src/**/*.{js,ts,jsx,tsx,mdx}"],
  theme: {
    extend: {
      colors: {
        px: {
          bg: "rgb(var(--px-bg) / <alpha-value>)",
          surface: "rgb(var(--px-surface) / <alpha-value>)",
          elevated: "rgb(var(--px-elevated) / <alpha-value>)",
          border: "rgb(var(--px-border) / <alpha-value>)",
          text: "rgb(var(--px-text) / <alpha-value>)",
          muted: "rgb(var(--px-muted) / <alpha-value>)",
          accent: "rgb(var(--px-accent) / <alpha-value>)",
          brand: "rgb(var(--px-brand) / <alpha-value>)",
          success: "rgb(var(--px-success) / <alpha-value>)",
          warning: "rgb(var(--px-warning) / <alpha-value>)",
          danger: "rgb(var(--px-danger) / <alpha-value>)",
          info: "rgb(var(--px-info) / <alpha-value>)",
          sidebarBg: "rgb(var(--px-sidebar-bg) / <alpha-value>)",
          sidebarSurface: "rgb(var(--px-sidebar-surface) / <alpha-value>)",
          sidebarBorder: "rgb(var(--px-sidebar-border) / <alpha-value>)",
          sidebarText: "rgb(var(--px-sidebar-text) / <alpha-value>)",
          sidebarMuted: "rgb(var(--px-sidebar-muted) / <alpha-value>)",
          sidebarActiveBg: "rgb(var(--px-sidebar-active-bg) / <alpha-value>)",
          sidebarActiveText: "rgb(var(--px-sidebar-active-text) / <alpha-value>)",
        },
      },
      fontFamily: {
        display: ["var(--font-display)", "Space Grotesk", "system-ui", "sans-serif"],
        sans: ["var(--font-inter)", "Inter", "system-ui", "sans-serif"],
        mono: ["var(--font-mono)", "JetBrains Mono", "ui-monospace", "monospace"],
      },
    },
  },
  plugins: [],
};
export default config;

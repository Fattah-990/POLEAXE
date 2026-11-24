import type { Metadata } from "next";
import SplashScreen from "@/components/ui/SplashScreen";
import "./globals.css";

export const metadata: Metadata = {
  title: "POLEAXE",
  description:
    "Unified offensive security workbench for authorized penetration testing, scope enforcement, controlled execution, hunt intelligence, evidence management, and reporting.",
  icons: {
    icon: [
      { url: "/favicon.ico", sizes: "any" },
      { url: "/brand/logo.svg", type: "image/svg+xml" },
    ],
    apple: "/brand/apple-touch-icon.png",
  },
};

const THEME_INIT_SCRIPT = `(function(){try{var t=localStorage.getItem('poleaxe-theme');if(t==='light'||t==='dark'){document.documentElement.dataset.theme=t;}else{document.documentElement.dataset.theme='dark';}}catch(e){document.documentElement.dataset.theme='dark';}})();`;

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html
      lang="en"
      data-theme="dark"
      suppressHydrationWarning
      className="font-inter font-mono font-display"
    >
      <head>
        <script dangerouslySetInnerHTML={{ __html: THEME_INIT_SCRIPT }} />
      </head>
      <body className="font-sans antialiased bg-px-bg text-px-text min-h-screen">
        <SplashScreen />
        {children}
      </body>
    </html>
  );
}

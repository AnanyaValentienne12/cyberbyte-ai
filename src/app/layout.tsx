import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "CyberByte AI — AI-powered intelligence for a safer web",
  description:
    "Paste any URL and CyberByte AI investigates it for phishing, brand impersonation, and malicious-site indicators in seconds.",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" className="h-full antialiased">
      <body className="min-h-full flex flex-col">{children}</body>
    </html>
  );
}

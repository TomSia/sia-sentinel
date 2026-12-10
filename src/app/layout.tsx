import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: { default: "SIA Sentinel", template: "%s · SIA Sentinel" },
  description: "Know your risks. Secure your business. Security monitoring for New Zealand small businesses.",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en-NZ">
      <body className="min-h-screen font-sans antialiased">{children}</body>
    </html>
  );
}

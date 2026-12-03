import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Email Deliverability & Reputation Checker",
  description:
    "Check domain MX, SPF, DMARC, DNSBL blocklists, Reverse DNS (FCrDNS), and Sender Score reputation in real time.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="min-h-screen antialiased">{children}</body>
    </html>
  );
}

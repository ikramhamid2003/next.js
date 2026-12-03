/**
 * Root layout for the Next.js App Router.
 *
 * Wraps every page in the <html> / <body> shell, imports the global Tailwind
 * stylesheet (app/globals.css), and exports the site metadata that the browser
 * tab, bookmarks and link previews use (title + description).
 *
 * Pages themselves are rendered inside <main> in app/page.tsx.
 */

import type { Metadata } from "next";
import "./globals.css";

/**
 * The metadata Next.js renders into the <head> of every page: the browser tab
 * title and the description used by bookmarks and link previews.
 */
export const metadata: Metadata = {
  title: "Email Deliverability & Reputation Checker",
  description:
    "Check domain MX, SPF, DMARC, DNSBL blocklists, Reverse DNS (FCrDNS), and Sender Score reputation in real time.",
};

/**
 * The root layout that wraps every page of the application.
 *
 * @param props.children The page or nested layout to render inside the shell.
 */
export default function RootLayout({
  children,
}: Readonly<{
  /** The page content rendered inside the html/body shell. */
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="min-h-screen antialiased">{children}</body>
    </html>
  );
}

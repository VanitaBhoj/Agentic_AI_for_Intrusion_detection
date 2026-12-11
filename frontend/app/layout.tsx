import "./globals.css";
import type { ReactNode } from "react";
import Link from "next/link";

export const metadata = {
  title: "Agentic AI IDS",
  description: "Analyst dashboard for hybrid intrusion detection and response",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>
        <div className="min-h-screen">
          <header className="border-b border-slate-800 bg-ink/90">
            <div className="mx-auto flex max-w-6xl items-center justify-between px-6 py-4">
              <div>
                <p className="text-xs uppercase tracking-[0.2em] text-cyan-400">SOC prototype</p>
                <h1 className="text-lg font-semibold">Agentic AI IDS</h1>
              </div>
              <nav className="flex gap-4 text-sm text-slate-300">
                <Link href="/">Overview</Link>
                <Link href="/ips">All IPs</Link>
                <Link href="/incidents">Incidents</Link>
                <Link href="/audit">Audit log</Link>
              </nav>
            </div>
          </header>
          <main className="mx-auto max-w-6xl px-6 py-8">{children}</main>
        </div>
      </body>
    </html>
  );
}

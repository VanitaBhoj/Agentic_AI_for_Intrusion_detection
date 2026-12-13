import "./globals.css";
import type { ReactNode } from "react";
import Link from "next/link";

export const metadata = {
  title: "Agentic AI IDS | Security Operations",
  description: "Security operations dashboard for AI-powered intrusion detection and response",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>
        <div className="min-h-screen">
          <header className="sticky top-0 z-20 border-b border-slate-200/80 bg-white/90 shadow-[0_4px_20px_rgba(15,35,63,0.04)] backdrop-blur-xl">
            <div className="mx-auto flex max-w-7xl flex-col gap-3 px-4 py-3 sm:px-6 md:h-[76px] md:flex-row md:items-center md:justify-between md:gap-6 lg:px-8">
              <Link href="/" className="flex items-center gap-3 self-start md:self-auto">
                <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-slate-900 to-teal-800 text-white shadow-md shadow-teal-900/15">
                  <svg aria-hidden="true" viewBox="0 0 24 24" fill="none" className="h-5 w-5">
                    <path d="M12 3 19 6v5c0 4.7-2.9 8-7 10-4.1-2-7-5.3-7-10V6l7-3Z" stroke="currentColor" strokeWidth="1.7" strokeLinejoin="round" />
                    <path d="m9 12 2 2 4-4" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                </span>
                <span>
                  <span className="block text-[10px] font-bold uppercase tracking-[0.2em] text-teal-700">Security operations</span>
                  <span className="block text-base font-bold tracking-tight text-slate-900">Agentic AI <span className="text-teal-700">IDS</span></span>
                </span>
              </Link>
              <nav aria-label="Main navigation" className="flex gap-1 overflow-x-auto pb-1 md:pb-0">
                <Link className="nav-link" href="/">
                  <svg aria-hidden="true" viewBox="0 0 20 20" fill="none" className="h-4 w-4"><path d="M3 10h5V3H3v7Zm9 7h5V9h-5v8ZM3 17h5v-4H3v4Zm9-12v2h5V3h-5v2Z" fill="currentColor" /></svg>
                  Overview
                </Link>
                <Link className="nav-link" href="/ips">
                  <svg aria-hidden="true" viewBox="0 0 20 20" fill="none" className="h-4 w-4"><circle cx="10" cy="10" r="6.5" stroke="currentColor" strokeWidth="1.5" /><circle cx="10" cy="10" r="2" fill="currentColor" /><path d="M10 1.8v2M18.2 10h-2M10 18.2v-2M1.8 10h2" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" /></svg>
                  Monitored IPs
                </Link>
                <Link className="nav-link" href="/incidents">
                  <svg aria-hidden="true" viewBox="0 0 20 20" fill="none" className="h-4 w-4"><path d="M10 2.5 18 17H2l8-14.5Z" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" /><path d="M10 7v4m0 2.5v.1" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" /></svg>
                  Incidents
                </Link>
                <Link className="nav-link" href="/audit">
                  <svg aria-hidden="true" viewBox="0 0 20 20" fill="none" className="h-4 w-4"><path d="M5 3.5h8l2 2V16H5V3.5Z" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" /><path d="M8 8h4m-4 3h4m-4 3h2" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" /></svg>
                  Audit trail
                </Link>
              </nav>
              <div className="hidden items-center gap-2 rounded-full border border-emerald-100 bg-emerald-50 px-3 py-1.5 text-xs font-semibold text-emerald-800 lg:flex">
                <span className="h-2 w-2 rounded-full bg-emerald-500" />
                Detection workspace
              </div>
            </div>
          </header>
          <main className="mx-auto max-w-7xl px-4 py-7 sm:px-6 sm:py-9 lg:px-8">{children}</main>
        </div>
      </body>
    </html>
  );
}

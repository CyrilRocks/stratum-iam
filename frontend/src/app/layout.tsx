import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "StratumIAM — Autonomous Multi-Cloud IAM, CSPM & AI Security Platform",
  description:
    "Minimum Security Baseline CSPM, Graph IAM Blast-Radius Analyzer, Just-in-Time PAM, and ML Behavioral Security Analytics.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#070b14] text-slate-100 antialiased">
        {children}
      </body>
    </html>
  );
}

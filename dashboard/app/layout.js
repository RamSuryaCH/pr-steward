import './globals.css';

export const metadata = {
  title: 'PR Steward dashboard (local stub)',
  description: 'Local view of PR Steward audit records, built from the local mocks.',
};

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}

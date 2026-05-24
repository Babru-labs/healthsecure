# HealthSecure web dashboard

Next.js 14 (App Router) + Tailwind 3 + shadcn/ui + Tanstack Query.

## Prerequisites

- Node 20+
- pnpm: `npm install -g pnpm`

## First-time setup

```bash
cp .env.example .env.local
pnpm install
```

The API base URL defaults to `http://localhost:8000`. Override with
`NEXT_PUBLIC_API_URL` in `.env.local` if you run the FastAPI server on
a different port.

## Develop

```bash
pnpm dev      # http://localhost:3000
pnpm test     # vitest run
pnpm build    # production build (catches TS errors dev mode hides)
```

## Architecture

```
src/
├── app/                      # Next App Router pages
│   ├── (auth)/               # public routes — login + signup
│   ├── (app)/                # protected routes — auth gate in (app)/layout.tsx
│   └── layout.tsx            # root: <Providers> wraps QueryClient + Toaster
├── components/
│   ├── ui/                   # shadcn/ui primitives (copy-paste, no runtime)
│   ├── app-shell.tsx         # top bar + sidebar
│   ├── providers.tsx         # QueryClient + Toaster
│   └── severity-pill.tsx     # severity badge — shares colors with HTML report
├── lib/
│   ├── api/                  # apiFetch + per-resource modules + Tanstack hooks
│   ├── auth/store.ts         # zustand session store (sessionStorage)
│   ├── validators/           # zod schemas for forms
│   ├── severity.ts           # canonical severity palette
│   └── utils.ts              # cn() helper
└── test/                     # vitest specs
```

### Auth model

Bearer tokens stored in **sessionStorage** (not localStorage, not cookies).
Tokens vanish on tab close — a conservative default while the dashboard
is internal-tooling-grade. The API runs with `allow_credentials=False`,
so CORS is permissive on origin but no cookies are sent either way.

"use client";

/**
 * App-wide chrome: top bar + collapsible left sidebar.
 *
 * Visual tone matches the exported HTML report: light, professional,
 * not flashy. Severity color is reserved for severity-bearing UI.
 */

import * as React from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  ChevronDown,
  LayoutDashboard,
  ListChecks,
  LogOut,
  Menu,
  Settings,
  ShieldCheck,
  Target as TargetIcon,
  User as UserIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Separator } from "@/components/ui/separator";
import { logout as apiLogout } from "@/lib/api/auth";
import type { User } from "@/lib/api/types";
import { useAuthStore } from "@/lib/auth/store";
import { cn } from "@/lib/utils";

type NavItem = {
  label: string;
  href: string;
  icon: React.ComponentType<{ className?: string }>;
  disabled?: boolean;
  disabledReason?: string;
};

const NAV: NavItem[] = [
  { label: "Dashboard", href: "/dashboard", icon: LayoutDashboard },
  {
    label: "Scans",
    href: "/scans",
    icon: ShieldCheck,
    disabled: true,
    disabledReason: "Coming soon",
  },
  {
    label: "Targets",
    href: "/targets",
    icon: TargetIcon,
    disabled: true,
    disabledReason: "Coming soon",
  },
  {
    label: "Findings",
    href: "/findings",
    icon: ListChecks,
    disabled: true,
    disabledReason: "Coming soon",
  },
  {
    label: "Settings",
    href: "/settings",
    icon: Settings,
    disabled: true,
    disabledReason: "Coming soon",
  },
];

/**
 * Two-letter initials for the avatar, or ``null`` to signal the caller
 * should render the User icon fallback instead.
 *
 * Order of preference:
 *   1. ``user.name`` (future field on the API — wired but not yet
 *      populated; the cast is a single point to remove once it exists)
 *      → first letter of first word + first letter of last word.
 *   2. Letters from the email's local-part (digits/symbols stripped so
 *      ``smoke-1779607189359@x`` → "SM", not "S1").
 *   3. Anything shorter than two letters falls through to the icon.
 */
function userInitials(user: User | null | undefined): string | null {
  if (!user) return null;

  const name = (user as User & { name?: string }).name;
  if (name) {
    const words = name.trim().split(/\s+/).filter(Boolean);
    const first = words[0]?.[0] ?? "";
    const last = words.length > 1 ? (words[words.length - 1]?.[0] ?? "") : "";
    const combined = (first + last).toUpperCase();
    if (combined.length >= 2) return combined;
  }

  const local = user.email.split("@")[0] ?? "";
  const letters = local.replace(/[^A-Za-z]/g, "");
  if (letters.length >= 2) return letters.slice(0, 2).toUpperCase();
  return null;
}

function NavLink({ item, onNavigate }: { item: NavItem; onNavigate?: () => void }) {
  const pathname = usePathname();
  const active = pathname === item.href || pathname.startsWith(`${item.href}/`);
  const Icon = item.icon;

  if (item.disabled) {
    return (
      <span
        title={item.disabledReason}
        className="flex cursor-not-allowed items-center gap-3 rounded-md px-3 py-2 text-sm text-muted-foreground opacity-60"
      >
        <Icon className="h-4 w-4" />
        {item.label}
      </span>
    );
  }

  return (
    <Link
      href={item.href}
      onClick={onNavigate}
      className={cn(
        "flex items-center gap-3 rounded-md px-3 py-2 text-sm transition-colors",
        active
          ? "bg-secondary text-secondary-foreground font-medium"
          : "text-muted-foreground hover:bg-secondary/60 hover:text-foreground",
      )}
    >
      <Icon className="h-4 w-4" />
      {item.label}
    </Link>
  );
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const { user, organization, clearSession } = useAuthStore();
  const [mobileOpen, setMobileOpen] = React.useState(false);

  const onLogout = async () => {
    await apiLogout();
    clearSession();
    toast("Signed out");
    router.push("/login");
  };

  return (
    <div className="flex min-h-screen flex-col bg-background">
      {/* Top bar */}
      <header className="sticky top-0 z-30 flex h-14 items-center gap-3 border-b bg-background px-4 md:px-6">
        <Button
          variant="ghost"
          size="icon"
          className="md:hidden"
          onClick={() => setMobileOpen((v) => !v)}
          aria-label="Toggle navigation"
        >
          <Menu className="h-5 w-5" />
        </Button>

        <Link href="/dashboard" className="flex items-center gap-2 font-semibold tracking-tight">
          <ShieldCheck className="h-5 w-5" />
          HealthSecure
        </Link>

        <Separator orientation="vertical" className="hidden md:block h-6" />

        {/* Org switcher placeholder — visual affordance only in v1.
            The chevron + hover hint signals "this will be clickable later"
            without misleading users into expecting it works today.
            Org name truncates so a long tenant name can't push the user
            menu off-screen. */}
        <div className="hidden md:flex min-w-0 items-center gap-2 text-sm text-muted-foreground rounded border border-transparent px-2 py-1 hover:bg-slate-50">
          <span className="max-w-[200px] truncate text-foreground">
            {organization?.name ?? "—"}
          </span>
          <ChevronDown className="h-4 w-4 shrink-0 opacity-50" />
        </div>

        <div className="ml-auto flex items-center">
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="ghost" className="gap-2" aria-label="User menu">
                <span className="flex h-7 w-7 items-center justify-center rounded-full border border-slate-200 bg-secondary text-xs font-medium">
                  {userInitials(user) ?? (
                    <UserIcon
                      className="h-3.5 w-3.5 text-muted-foreground"
                      aria-hidden
                    />
                  )}
                </span>
                <ChevronDown className="h-4 w-4 text-muted-foreground" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-56">
              <DropdownMenuLabel className="font-normal">
                <div className="text-xs text-muted-foreground">Signed in as</div>
                <div className="truncate text-sm">{user?.email ?? "—"}</div>
              </DropdownMenuLabel>
              <DropdownMenuSeparator />
              <DropdownMenuItem disabled>
                <Settings className="mr-2 h-4 w-4" />
                Settings
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem onClick={onLogout}>
                <LogOut className="mr-2 h-4 w-4" />
                Logout
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </header>

      <div className="flex flex-1">
        {/* Sidebar — fixed-width on md+, mobile drawer below md */}
        <aside
          className={cn(
            "border-r bg-background md:w-60 md:shrink-0",
            "md:block",
            mobileOpen ? "block absolute inset-y-14 left-0 z-20 w-60" : "hidden",
          )}
        >
          <nav className="flex flex-col gap-1 p-3">
            {NAV.map((item) => (
              <NavLink
                key={item.href}
                item={item}
                onNavigate={() => setMobileOpen(false)}
              />
            ))}
          </nav>
        </aside>

        {/* Main */}
        <main className="flex-1 min-w-0 p-6 md:p-8">{children}</main>
      </div>
    </div>
  );
}

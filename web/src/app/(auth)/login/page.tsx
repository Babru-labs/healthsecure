"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { zodResolver } from "@hookform/resolvers/zod";
import { useForm } from "react-hook-form";
import { toast } from "sonner";
import { ShieldCheck } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Form,
  FormControl,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { ApiError } from "@/lib/api/client";
import { getMe, login } from "@/lib/api/auth";
import { useAuthStore } from "@/lib/auth/store";
import { LoginSchema, type LoginValues } from "@/lib/validators/auth";

export default function LoginPage() {
  const router = useRouter();
  const { setSession } = useAuthStore();
  const [submitError, setSubmitError] = React.useState<string | null>(null);

  const form = useForm<LoginValues>({
    resolver: zodResolver(LoginSchema),
    defaultValues: { email: "", password: "" },
  });

  const onSubmit = form.handleSubmit(async (values) => {
    setSubmitError(null);
    try {
      const { access_token } = await login(values.email, values.password);
      // Persist the token first so the subsequent /me request includes it.
      useAuthStore.setState({ accessToken: access_token });
      const me = await getMe();
      setSession({
        accessToken: access_token,
        user: me.user,
        organization: me.organization,
      });
      toast("Welcome back");
      router.push("/dashboard");
    } catch (err) {
      useAuthStore.getState().clearSession();
      if (err instanceof ApiError) {
        if (err.status === 400 || err.status === 401) {
          setSubmitError("Invalid email or password.");
          return;
        }
        setSubmitError(err.code || "Login failed.");
        return;
      }
      setSubmitError("Login failed. Check your connection and try again.");
    }
  });

  return (
    <Card className="w-full">
      <CardHeader className="text-center">
        <div className="mx-auto mb-2 flex h-10 w-10 items-center justify-center rounded-md bg-primary text-primary-foreground">
          <ShieldCheck className="h-5 w-5" />
        </div>
        <CardTitle>Sign in to HealthSecure</CardTitle>
        <CardDescription>
          Continuous security scans for health-tech APIs.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <Form {...form}>
          <form className="space-y-4" onSubmit={onSubmit} noValidate>
            <FormField
              control={form.control}
              name="email"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>Email</FormLabel>
                  <FormControl>
                    <Input
                      type="email"
                      autoComplete="email"
                      placeholder="you@example.com"
                      {...field}
                    />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
            <FormField
              control={form.control}
              name="password"
              render={({ field }) => (
                <FormItem>
                  <div className="flex items-center justify-between">
                    <FormLabel>Password</FormLabel>
                    <span
                      title="Coming soon"
                      className="cursor-not-allowed text-xs text-muted-foreground opacity-60"
                    >
                      Forgot password?
                    </span>
                  </div>
                  <FormControl>
                    <Input
                      type="password"
                      autoComplete="current-password"
                      {...field}
                    />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
            {submitError ? (
              <p
                role="alert"
                className="text-sm font-medium text-destructive"
              >
                {submitError}
              </p>
            ) : null}
            <Button
              type="submit"
              className="w-full"
              disabled={form.formState.isSubmitting}
            >
              {form.formState.isSubmitting ? "Signing in…" : "Sign in"}
            </Button>
          </form>
        </Form>
      </CardContent>
      <CardFooter className="justify-center text-sm text-muted-foreground">
        Don&apos;t have an account?{" "}
        <Link href="/signup" className="ml-1 font-medium text-foreground hover:underline">
          Sign up
        </Link>
      </CardFooter>
    </Card>
  );
}

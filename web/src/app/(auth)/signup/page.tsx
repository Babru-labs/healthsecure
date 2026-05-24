"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { zodResolver } from "@hookform/resolvers/zod";
import { useForm } from "react-hook-form";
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
import { signup } from "@/lib/api/auth";
import { useAuthStore } from "@/lib/auth/store";
import { SignupSchema, type SignupValues, toSlug } from "@/lib/validators/auth";

export default function SignupPage() {
  const router = useRouter();
  const { setSession } = useAuthStore();
  const [submitError, setSubmitError] = React.useState<string | null>(null);
  const [slugTouched, setSlugTouched] = React.useState(false);

  const form = useForm<SignupValues>({
    resolver: zodResolver(SignupSchema),
    defaultValues: {
      email: "",
      password: "",
      organization_name: "",
      organization_slug: "",
    },
  });

  // Derive a slug from the org name until the user types into the slug
  // field — preserves whatever they type after that.
  const orgName = form.watch("organization_name");
  React.useEffect(() => {
    if (slugTouched) return;
    const derived = toSlug(orgName);
    form.setValue("organization_slug", derived, { shouldValidate: !!derived });
  }, [orgName, slugTouched, form]);

  const onSubmit = form.handleSubmit(async (values) => {
    setSubmitError(null);
    form.clearErrors();
    try {
      const result = await signup(values);
      setSession({
        accessToken: result.access_token,
        user: result.user,
        organization: result.organization,
      });
      router.push("/dashboard");
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.code === "organization_slug_taken") {
          form.setError("organization_slug", {
            message: "This slug is already taken.",
          });
          return;
        }
        if (err.code === "email_taken") {
          form.setError("email", { message: "An account with this email already exists." });
          return;
        }
        if (err.code === "organization_slug_invalid") {
          form.setError("organization_slug", {
            message: "Slug must be lowercase letters, digits, and hyphens.",
          });
          return;
        }
        if (err.status === 422) {
          // Server-side password validator (catches anything the client schema missed)
          form.setError("password", { message: err.code });
          return;
        }
        setSubmitError(err.code || "Signup failed.");
        return;
      }
      setSubmitError("Signup failed. Check your connection and try again.");
    }
  });

  return (
    <Card className="w-full">
      <CardHeader className="text-center">
        <div className="mx-auto mb-2 flex h-10 w-10 items-center justify-center rounded-md bg-primary text-primary-foreground">
          <ShieldCheck className="h-5 w-5" />
        </div>
        <CardTitle>Create your organization</CardTitle>
        <CardDescription>
          You&apos;ll be the first user — additional teammates are added later.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <Form {...form}>
          <form className="space-y-4" onSubmit={onSubmit} noValidate>
            <FormField
              control={form.control}
              name="organization_name"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>Organization name</FormLabel>
                  <FormControl>
                    <Input placeholder="Acme Health" {...field} />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
            <FormField
              control={form.control}
              name="organization_slug"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>Slug</FormLabel>
                  <FormControl>
                    <Input
                      placeholder="acme-health"
                      {...field}
                      onChange={(e) => {
                        setSlugTouched(true);
                        field.onChange(e);
                      }}
                    />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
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
                  <FormLabel>Password</FormLabel>
                  <FormControl>
                    <Input
                      type="password"
                      autoComplete="new-password"
                      {...field}
                    />
                  </FormControl>
                  <p className="text-xs text-muted-foreground">
                    At least 12 characters, with one letter and one digit.
                  </p>
                  <FormMessage />
                </FormItem>
              )}
            />
            {submitError ? (
              <p role="alert" className="text-sm font-medium text-destructive">
                {submitError}
              </p>
            ) : null}
            <Button
              type="submit"
              className="w-full"
              disabled={form.formState.isSubmitting}
            >
              {form.formState.isSubmitting ? "Creating account…" : "Create account"}
            </Button>
          </form>
        </Form>
      </CardContent>
      <CardFooter className="justify-center text-sm text-muted-foreground">
        Already have an account?{" "}
        <Link href="/login" className="ml-1 font-medium text-foreground hover:underline">
          Sign in
        </Link>
      </CardFooter>
    </Card>
  );
}

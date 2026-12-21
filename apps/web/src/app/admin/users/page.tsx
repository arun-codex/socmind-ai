"use client";

import React, { useCallback, useEffect, useState } from "react";
import { CheckCircle2, KeyRound, LogOut, Plus, Search, ShieldAlert, UserCheck, Users } from "lucide-react";
import { ApiError, api } from "@/lib/api";
import type { AdminUsersSummary, User, UserRole } from "@/lib/types";
import { formatUtcDateTime } from "@/lib/utils";
import { useAuth } from "@/components/auth-provider";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { useToast } from "@/components/ui/toast";

export default function AdminUsersPage() {
  const { session } = useAuth();
  const { notify } = useToast();

  const [summary, setSummary] = useState<AdminUsersSummary | null>(null);
  const [users, setUsers] = useState<User[]>([]);
  const [search, setSearch] = useState("");
  const [roleFilter, setRoleFilter] = useState<UserRole | "">("");
  const [statusFilter, setStatusFilter] = useState<"active" | "suspended" | "pending" | "">("");
  const [loading, setLoading] = useState(true);

  const [showCreate, setShowCreate] = useState(false);
  const [newName, setNewName] = useState("");
  const [newHandle, setNewHandle] = useState("");
  const [newEmail, setNewEmail] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newRole, setNewRole] = useState<UserRole>("viewer");
  const [createBusy, setCreateBusy] = useState(false);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [sumRes, uRes] = await Promise.all([
        api.getAdminUsersSummary(),
        api.getAdminUsers({
          search: search.trim() || undefined,
          role: roleFilter || undefined,
          status: statusFilter || undefined,
        }),
      ]);
      setSummary(sumRes);
      setUsers(uRes.items);
    } catch (err) {
      notify(err instanceof ApiError ? err.message : "Failed to load users.", "error");
    } finally {
      setLoading(false);
    }
  }, [search, roleFilter, statusFilter, notify]);

  useEffect(() => {
    if (session?.user.role === "admin") {
      void loadData();
    }
  }, [session, loadData]);

  if (session?.user.role !== "admin") {
    return (
      <Card className="p-6">
        <EmptyState
          icon={<ShieldAlert className="h-6 w-6 text-danger" />}
          title="403 · Administrator access required"
          description="Only an administrator can manage user accounts, roles, and sessions."
        />
      </Card>
    );
  }

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreateBusy(true);
    try {
      await api.createAdminUser({
        full_name: newName.trim(),
        username: newHandle.trim().toLowerCase(),
        email: newEmail.trim().toLowerCase(),
        password: newPassword,
        role: newRole,
        active: true,
        email_verified: true,
      });
      setNewName("");
      setNewHandle("");
      setNewEmail("");
      setNewPassword("");
      setShowCreate(false);
      notify("User account created.");
      void loadData();
    } catch (err) {
      notify(err instanceof ApiError ? err.message : "Could not create user.", "error");
    } finally {
      setCreateBusy(false);
    }
  };

  const handleRoleStatus = async (u: User, role: UserRole, active: boolean) => {
    const actionLabel =
      u.active !== active
        ? active
          ? `reactivate account '${u.handle}'`
          : `suspend account '${u.handle}'`
        : `change role of '${u.handle}' from '${u.role}' to '${role}'`;
    if (typeof window !== "undefined" && !window.confirm(`Confirm action: ${actionLabel}? Existing sessions for this user will be revoked.`)) {
      return;
    }
    try {
      await api.updateUser(u.id, { role, active });
      notify(`Updated ${u.handle} → ${role} (${active ? "active" : "suspended"}).`);
      void loadData();
    } catch (err) {
      notify(err instanceof ApiError ? err.message : "Update failed.", "error");
    }
  };

  const handleApprove = async (u: User) => {
    if (typeof window !== "undefined" && !window.confirm(`Approve registration for '${u.handle}' with read-only Viewer role?`)) {
      return;
    }
    try {
      await api.approveAdminUser(u.id, "viewer");
      notify(`Approved ${u.handle} as Viewer.`);
      void loadData();
    } catch (err) {
      notify(err instanceof ApiError ? err.message : "Approval failed.", "error");
    }
  };

  const handleRevokeSessions = async (u: User) => {
    if (typeof window !== "undefined" && !window.confirm(`Revoke all active sessions for '${u.handle}'? They will be signed out immediately.`)) {
      return;
    }
    try {
      const res = await api.revokeAdminUserSessions(u.id);
      notify(`Revoked ${res.sessions_revoked} session(s) for ${u.handle}.`);
      void loadData();
    } catch (err) {
      notify(err instanceof ApiError ? err.message : "Could not revoke sessions.", "error");
    }
  };

  const handleInitiateReset = async (u: User) => {
    if (typeof window !== "undefined" && !window.confirm(`Send a single-use password reset link to '${u.handle}'?`)) {
      return;
    }
    try {
      await api.initiateAdminPasswordReset(u.id);
      notify(`Password reset email sent to ${u.handle}.`);
    } catch (err) {
      notify(err instanceof ApiError ? err.message : "Email reset unavailable.", "error");
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[1.6rem] font-semibold tracking-[-0.04em] text-ink">
            User Management
          </h1>
          <p className="text-xs text-muted mt-1">
            Provision accounts, approve registrations, assign roles, suspend users, and revoke sessions.
          </p>
        </div>
        <Button variant="primary" size="sm" onClick={() => setShowCreate((v) => !v)}>
          <Plus className="h-4 w-4" />
          Create user
        </Button>
      </div>

      {summary && (
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
          {[
            ["Total Users", summary.total_users],
            ["Active Users", summary.active_users],
            ["Suspended", summary.suspended_users],
            ["Pending Approval", summary.pending_registrations],
            ["Verified Emails", summary.verified_users],
            ["Active Sessions", summary.active_sessions],
            ["Logins (24h)", summary.recent_logins_24h],
            ["Failed Logins (24h)", summary.failed_logins_24h],
          ].map(([label, val]) => (
            <Card key={String(label)} className="p-3.5">
              <div className="text-[11px] text-muted">{label}</div>
              <div className="mt-1 text-xl font-semibold text-ink tabular-nums">{val}</div>
            </Card>
          ))}
        </div>
      )}

      {showCreate && (
        <Card className="p-5">
          <form onSubmit={handleCreate} className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
            <input
              type="text"
              required
              placeholder="Full name"
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              className="rounded-[9px] border border-border bg-surface px-3 py-2 text-ink"
            />
            <input
              type="text"
              required
              placeholder="Username"
              value={newHandle}
              onChange={(e) => setNewHandle(e.target.value)}
              className="rounded-[9px] border border-border bg-surface px-3 py-2 text-ink"
            />
            <input
              type="email"
              required
              placeholder="Email address"
              value={newEmail}
              onChange={(e) => setNewEmail(e.target.value)}
              className="rounded-[9px] border border-border bg-surface px-3 py-2 text-ink"
            />
            <input
              type="password"
              required
              minLength={12}
              placeholder="Temporary password (min 12 chars)"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="rounded-[9px] border border-border bg-surface px-3 py-2 text-ink sm:col-span-2"
            />
            <div className="flex gap-2">
              <select
                value={newRole}
                onChange={(e) => setNewRole(e.target.value as UserRole)}
                className="flex-1 rounded-[9px] border border-border bg-surface px-2.5 py-2 text-ink"
              >
                <option value="viewer">Viewer</option>
                <option value="analyst">Analyst</option>
                <option value="admin">Admin</option>
              </select>
              <Button type="submit" variant="primary" size="sm" disabled={createBusy}>
                {createBusy ? "Creating…" : "Add"}
              </Button>
            </div>
          </form>
        </Card>
      )}

      <Card className="p-4 space-y-4">
        <div className="flex flex-wrap gap-2">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="h-3.5 w-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search name, username, or email…"
              className="w-full rounded-[9px] border border-border bg-surface pl-8 pr-3 py-1.5 text-xs text-ink"
            />
          </div>
          <select
            value={roleFilter}
            onChange={(e) => setRoleFilter(e.target.value as UserRole | "")}
            className="rounded-[9px] border border-border bg-surface px-2.5 py-1.5 text-xs text-ink"
          >
            <option value="">All roles</option>
            <option value="admin">Admin</option>
            <option value="analyst">Analyst</option>
            <option value="viewer">Viewer</option>
          </select>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as "active" | "suspended" | "pending" | "")}
            className="rounded-[9px] border border-border bg-surface px-2.5 py-1.5 text-xs text-ink"
          >
            <option value="">All statuses</option>
            <option value="active">Active</option>
            <option value="suspended">Suspended</option>
            <option value="pending">Pending approval</option>
          </select>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border text-muted">
              <tr>
                <th className="py-2 pr-3 font-medium">User</th>
                <th className="py-2 pr-3 font-medium">Role</th>
                <th className="py-2 pr-3 font-medium">Status</th>
                <th className="py-2 pr-3 font-medium">2FA</th>
                <th className="py-2 pr-3 font-medium">Last Login (UTC)</th>
                <th className="py-2 text-right font-medium">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {loading ? (
                <tr>
                  <td colSpan={6} className="py-6 text-center text-muted">
                    Loading users…
                  </td>
                </tr>
              ) : users.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-6 text-center text-muted">
                    <Users className="h-5 w-5 mx-auto mb-1 opacity-50" />
                    No matching users found.
                  </td>
                </tr>
              ) : (
                users.map((u) => (
                  <tr key={u.id}>
                    <td className="py-2.5 pr-3">
                      <div className="font-medium text-ink">{u.full_name || u.handle}</div>
                      <div className="text-[11px] font-mono text-muted">
                        @{u.handle} {u.email ? `· ${u.email}` : ""}
                      </div>
                    </td>
                    <td className="py-2.5 pr-3">
                      <select
                        value={u.role}
                        onChange={(e) => void handleRoleStatus(u, e.target.value as UserRole, u.active)}
                        className="rounded border border-border bg-surface px-2 py-1 text-[11px] text-ink"
                      >
                        <option value="viewer">Viewer</option>
                        <option value="analyst">Analyst</option>
                        <option value="admin">Admin</option>
                      </select>
                    </td>
                    <td className="py-2.5 pr-3">
                      {u.pending_approval ? (
                        <span className="rounded-full bg-amber/15 px-2 py-0.5 text-[10px] font-semibold text-amber">
                          Pending
                        </span>
                      ) : u.active ? (
                        <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2 py-0.5 text-[10px] font-semibold text-emerald-500">
                          <CheckCircle2 className="h-3 w-3" /> Active
                        </span>
                      ) : (
                        <span className="rounded-full bg-danger/15 px-2 py-0.5 text-[10px] font-semibold text-danger">
                          Suspended
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 pr-3 text-[11px] text-muted">
                      {u.mfa_enabled ? "On" : "Off"}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-muted">
                      {u.last_login_at ? formatUtcDateTime(u.last_login_at) : "Never"}
                    </td>
                    <td className="py-2.5 text-right space-x-1 whitespace-nowrap">
                      {u.pending_approval && (
                        <Button variant="primary" size="sm" onClick={() => void handleApprove(u)}>
                          <UserCheck className="h-3 w-3" /> Approve
                        </Button>
                      )}
                      {!u.pending_approval && (
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => void handleRoleStatus(u, u.role, !u.active)}
                        >
                          {u.active ? "Suspend" : "Reactivate"}
                        </Button>
                      )}
                      <Button variant="ghost" size="sm" title="Revoke sessions" onClick={() => void handleRevokeSessions(u)}>
                        <LogOut className="h-3 w-3" />
                      </Button>
                      <Button variant="ghost" size="sm" title="Send password reset email" onClick={() => void handleInitiateReset(u)}>
                        <KeyRound className="h-3 w-3" />
                      </Button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}

"use client";

import React from "react";
import ProfilePage from "@/app/profile/page";
import SecuritySettingsPage from "@/app/settings/security/page";

export default function AccountPage() {
  return (
    <div className="space-y-8">
      <ProfilePage />
      <div className="border-t border-border pt-6">
        <SecuritySettingsPage />
      </div>
    </div>
  );
}

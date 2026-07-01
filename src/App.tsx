import { useEffect } from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { HashRouter, Route, Routes } from "react-router-dom";
import { AppShell } from "./components/layout/AppShell";
import { Dashboard } from "./pages/Dashboard";
import { Agents } from "./pages/Agents";
import { ProjectSandbox } from "./pages/ProjectSandbox";
import { CommandGuard } from "./pages/CommandGuard";
import { SecretShield } from "./pages/SecretShield";
import { NetworkFirewall } from "./pages/NetworkFirewall";
import { PromptInjectionScanner } from "./pages/PromptInjectionScanner";
import { DiffReview } from "./pages/DiffReview";
import { AuditLogs } from "./pages/AuditLogs";
import { PolicyCenter } from "./pages/PolicyCenter";
import { AdvancedProtection } from "./pages/AdvancedProtection";
import { Settings } from "./pages/Settings";
import { useAppStore, useBootstrapApp } from "./store/appStore";
import { useApprovalStore } from "./store/approvalStore";

export default function App() {
  const bootstrap = useBootstrapApp();
  const startApprovalPolling = useApprovalStore((state) => state.startPolling);
  const stopApprovalPolling = useApprovalStore((state) => state.stopPolling);
  const setCloseDialogOpen = useAppStore((state) => state.setCloseDialogOpen);
  const setCloseActionPending = useAppStore((state) => state.setCloseActionPending);
  const setCloseBypassRequested = useAppStore((state) => state.setCloseBypassRequested);

  useEffect(() => {
    void bootstrap();
    startApprovalPolling();
    return () => stopApprovalPolling();
  }, [bootstrap, startApprovalPolling, stopApprovalPolling]);

  useEffect(() => {
    let unlisten: (() => void) | undefined;

    void getCurrentWindow()
      .onCloseRequested((event) => {
        const { closeBypassRequested } = useAppStore.getState();
        if (closeBypassRequested) {
          setCloseBypassRequested(false);
          return;
        }

        event.preventDefault();
        setCloseActionPending(false);
        setCloseDialogOpen(true);
      })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {
        // Ignore listener setup failures outside the desktop runtime.
      });

    return () => {
      unlisten?.();
    };
  }, [setCloseActionPending, setCloseBypassRequested, setCloseDialogOpen]);

  return (
    <HashRouter>
      <Routes>
        <Route element={<AppShell />}>
          <Route index element={<Dashboard />} />
          <Route path="/agents" element={<Agents />} />
          <Route path="/sandbox" element={<ProjectSandbox />} />
          <Route path="/command-guard" element={<CommandGuard />} />
          <Route path="/secret-shield" element={<SecretShield />} />
          <Route path="/network-firewall" element={<NetworkFirewall />} />
          <Route path="/prompt-scanner" element={<PromptInjectionScanner />} />
          <Route path="/diff-review" element={<DiffReview />} />
          <Route path="/audit-logs" element={<AuditLogs />} />
          <Route path="/policy-center" element={<PolicyCenter />} />
          <Route path="/advanced-protection" element={<AdvancedProtection />} />
          <Route path="/settings" element={<Settings />} />
        </Route>
      </Routes>
    </HashRouter>
  );
}

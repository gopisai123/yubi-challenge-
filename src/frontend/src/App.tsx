import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { Layout } from "@/components/Layout";
import { AuditEnginePage } from "@/pages/AuditEnginePage";
import { BenchmarkingPage } from "@/pages/BenchmarkingPage";
import { CallMonitoringPage } from "@/pages/CallMonitoringPage";
import { InvariantVerificationPage } from "@/pages/InvariantVerificationPage";
import { OverviewPage } from "@/pages/OverviewPage";
import { PolicyManagementPage } from "@/pages/PolicyManagementPage";
import { ViolationInvestigationPage } from "@/pages/ViolationInvestigationPage";

export function AppRoutes() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route path="/" element={<OverviewPage />} />
        <Route path="/calls" element={<CallMonitoringPage />} />
        <Route path="/engine" element={<AuditEnginePage />} />
        <Route path="/policies" element={<PolicyManagementPage />} />
        <Route path="/violations" element={<ViolationInvestigationPage />} />
        <Route path="/invariants" element={<InvariantVerificationPage />} />
        <Route path="/benchmarks" element={<BenchmarkingPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <AppRoutes />
    </BrowserRouter>
  );
}

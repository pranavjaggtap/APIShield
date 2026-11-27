import { BrowserRouter, Route, Routes } from "react-router-dom";
import { AuthProvider } from "./context/AuthContext";
import { AppShell } from "./components/layout/AppShell";
import { DashboardPage } from "./pages/DashboardPage";
import { ApiConsolePage } from "./pages/ApiConsolePage";
import { ThreatsPage } from "./pages/ThreatsPage";
import { RequestsPage } from "./pages/RequestsPage";
import { SecurityEventsPage } from "./pages/SecurityEventsPage";
import { AnalyticsPage } from "./pages/AnalyticsPage";
import { SettingsPage } from "./pages/SettingsPage";

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route element={<AppShell />}>
            <Route path="/" element={<DashboardPage />} />
            <Route path="/api-console" element={<ApiConsolePage />} />
            <Route path="/threats" element={<ThreatsPage />} />
            <Route path="/requests" element={<RequestsPage />} />
            <Route path="/security-events" element={<SecurityEventsPage />} />
            <Route path="/analytics" element={<AnalyticsPage />} />
            <Route path="/settings" element={<SettingsPage />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}

import { BrowserRouter, Route, Routes } from 'react-router-dom'
import Layout from './components/Layout.tsx'
import { AlertDetailPage, AlertList } from './pages/Alerts.tsx'
import Dashboard from './pages/Dashboard.tsx'
import { IndicatorDetailPage, IndicatorList } from './pages/Indicators.tsx'
import { InvestigationList, InvestigationWorkspace } from './pages/Investigations.tsx'
import { ReportViewer } from './pages/Reports.tsx'

function NotFound() {
  return (
    <>
      <h1>Not found</h1>
      <p className="muted">This page does not exist.</p>
    </>
  )
}

export function AppRoutes() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Dashboard />} />
        <Route path="alerts" element={<AlertList />} />
        <Route path="alerts/:alertId" element={<AlertDetailPage />} />
        <Route path="indicators" element={<IndicatorList />} />
        <Route path="indicators/:indicatorId" element={<IndicatorDetailPage />} />
        <Route path="investigations" element={<InvestigationList />} />
        <Route path="investigations/:investigationId" element={<InvestigationWorkspace />} />
        <Route path="reports/:reportId" element={<ReportViewer />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  )
}

export default function App() {
  return (
    <BrowserRouter>
      <AppRoutes />
    </BrowserRouter>
  )
}

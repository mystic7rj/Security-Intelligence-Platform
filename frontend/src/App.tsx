import { NavLink, Route, Routes } from "react-router-dom";
import Dashboard from "./pages/Dashboard";
import Search from "./pages/Search";
import Predict from "./pages/Predict";
import Alerts from "./pages/Alerts";
import Reports from "./pages/Reports";

const NAV = [
  { to: "/", label: "Dashboard", end: true },
  { to: "/search", label: "Search", end: false },
  { to: "/predict", label: "Severity Prediction", end: false },
  { to: "/alerts", label: "Alerts", end: false },
  { to: "/reports", label: "Reports", end: false },
];

export default function App() {
  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <span className="brand-mark">◆</span>
          <span>Security Intelligence Platform</span>
        </div>
        <nav className="nav">
          {NAV.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              className={({ isActive }) => (isActive ? "active" : "")}
            >
              {item.label}
            </NavLink>
          ))}
        </nav>
      </header>
      <main className="content">
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/search" element={<Search />} />
          <Route path="/predict" element={<Predict />} />
          <Route path="/alerts" element={<Alerts />} />
          <Route path="/reports" element={<Reports />} />
        </Routes>
      </main>
    </div>
  );
}

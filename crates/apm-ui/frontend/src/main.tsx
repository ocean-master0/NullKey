import React from "react";
import ReactDOM from "react-dom/client";
import "./index.css";
import { App } from "./App";
import { QuickLauncher } from "./features/launcher/QuickLauncher";
import { ErrorBoundary, installGlobalCrashHandlers } from "./components/ErrorBoundary";

installGlobalCrashHandlers();

const isLauncher =
  typeof window !== "undefined" &&
  new URLSearchParams(window.location.search).get("mode") === "launcher";

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <ErrorBoundary>{isLauncher ? <QuickLauncher /> : <App />}</ErrorBoundary>
  </React.StrictMode>,
);

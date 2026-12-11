import { Component } from "preact";
import type { ComponentChildren } from "preact";
import { AlertTriangle, RotateCcw } from "lucide-preact";
import { tr } from "./language";

export type ErrorBoundaryProps = {
  label?: string;
  children: ComponentChildren;
};

type ErrorBoundaryState = {
  error: Error | null;
};

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: unknown): ErrorBoundaryState {
    if (error instanceof Error) return { error };
    return { error: new Error(typeof error === "string" ? error : "Unexpected rendering error") };
  }

  componentDidCatch(error: unknown, errorInfo: { componentStack?: string }) {
    // Log rendering failure for diagnostics without crashing the surrounding workspace.
    console.error(`[ErrorBoundary${this.props.label ? `:${this.props.label}` : ""}]`, error, errorInfo);
  }

  private handleRetry = () => {
    this.setState({ error: null });
  };

  render() {
    const { error } = this.state;
    if (!error) return this.props.children;

    const heading = this.props.label
      ? `${tr("Section failed to render")}: ${tr(this.props.label)}`
      : tr("Something went wrong");

    return (
      <section class="error-boundary-card panel" role="alert">
        <div class="error-boundary-header">
          <AlertTriangle size={18} aria-hidden="true" />
          <h3 class="error-boundary-title">{heading}</h3>
        </div>
        <p class="error-boundary-message mono break-word">
          {error.message || tr("Unexpected error")}
        </p>
        <div class="error-boundary-actions">
          <button type="button" class="button" onClick={this.handleRetry}>
            <RotateCcw size={14} aria-hidden="true" />
            <span>{tr("Retry")}</span>
          </button>
        </div>
      </section>
    );
  }
}

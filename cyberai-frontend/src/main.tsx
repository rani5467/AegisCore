import React from 'react'
import ReactDOM from 'react-dom/client'
import App from './App'
import './index.css'

interface ErrorBoundaryProps {
  children: React.ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  error: Error | null;
  errorInfo: React.ErrorInfo | null;
}

class ErrorBoundary extends React.Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = { hasError: false, error: null, errorInfo: null };
  }

  static getDerivedStateFromError(error: Error): Partial<ErrorBoundaryState> {
    return { hasError: true };
  }

  componentDidCatch(error: Error, errorInfo: React.ErrorInfo): void {
    console.error("React Error Boundary Caught:", error, errorInfo);
    this.setState({ error, errorInfo });
  }

  render() {
    if (this.state.hasError) {
      return (
        <div style={{ padding: '20px', color: 'red', background: '#1a1a1a', minHeight: '100vh', fontFamily: 'monospace' }}>
          <h2>⚠️ AegisCore Platform Exception</h2>
          <p>A module has crashed. This is usually caused by unexpected data from the backend.</p>
          <details style={{ whiteSpace: 'pre-wrap', marginTop: '10px' }}>
            {this.state.error && this.state.error.toString()}
            <br />
            {this.state.errorInfo && this.state.errorInfo.componentStack}
          </details>
          <button
            style={{ marginTop: '20px', padding: '10px', background: 'var(--red)', color: 'white', border: 'none', cursor: 'pointer' }}
            onClick={() => window.location.reload()}
          >
            REBOOT DASHBOARD
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

const rootContainer = document.getElementById('root')! as HTMLElement & {
  _aegisRoot?: ReactDOM.Root;
};
const root = rootContainer._aegisRoot ?? ReactDOM.createRoot(rootContainer);
rootContainer._aegisRoot = root;
root.render(
  <React.StrictMode>
    <ErrorBoundary>
      <App />
    </ErrorBoundary>
  </React.StrictMode>,
)

import { Component, Suspense } from 'react';
import { LoaderCircle, ShieldAlert } from 'lucide-react';

class LazyChunkErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false };
  }

  static getDerivedStateFromError() {
    return { hasError: true };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="panel status-note" role="alert">
          <ShieldAlert size={16} />
          <span>Could not load {this.props.label || 'this view'}.</span>
          <button
            type="button"
            className="button-secondary"
            onClick={() => this.setState({ hasError: false })}
          >
            Retry
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

export default function LazyLoadBoundary({ label = 'view', children }) {
  return (
    <LazyChunkErrorBoundary label={label}>
      <Suspense
        fallback={
          <div className="panel status-note" role="status" aria-live="polite">
            <LoaderCircle size={16} className="spin" />
            <span>Loading {label}…</span>
          </div>
        }
      >
        {children}
      </Suspense>
    </LazyChunkErrorBoundary>
  );
}

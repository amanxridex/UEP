export interface ConformanceReport {
  passed: boolean;
  wireChecks: number;
  providerChecks: number;
  hostChecks: number;
  details: string[];
}

export function runNpmConformance(): Promise<ConformanceReport>;

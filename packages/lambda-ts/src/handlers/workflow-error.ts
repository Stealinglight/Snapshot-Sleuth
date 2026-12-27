/**
 * An error as Step Functions hands it to the state that catches it
 */
export interface WorkflowError {
  Error: string;
  /** Free text, or JSON with details of the service that failed. Can be missing. */
  Cause?: string;
}

interface StoppedContainer {
  Name?: string;
  /** Missing if the container did not start */
  ExitCode?: number;
  Reason?: string;
}

/** The text can come from the evidence disk or from the input, so its length is limited */
const LONGEST_REASON = 1000;

export function shorten(text: string): string {
  return text.length > LONGEST_REASON ? `${text.slice(0, LONGEST_REASON)}...` : text;
}

/** Say in one line what went wrong */
export function describeError({ Error: name, Cause: cause }: WorkflowError): string {
  return shorten([name, cause && readCause(cause)].filter(Boolean).join(': '));
}

/** Pick the message out of the details, which are long and would be cut off anywhere */
function readCause(cause: string): string {
  try {
    const details = JSON.parse(cause);
    // From a Lambda function
    if (details.errorMessage) return String(details.errorMessage);
    // From ECS, which describes the whole task
    if (details.StoppedReason) {
      const containers = (details.Containers ?? []).flatMap(({ Name, ExitCode, Reason }: StoppedContainer) => {
        const end = [typeof ExitCode === 'number' && `exit code ${ExitCode}`, Reason].filter(Boolean);
        return end.length ? [` (${Name}: ${end.join(', ')})`] : [];
      });
      return `${details.StoppedReason}${containers.join('')}`;
    }
  } catch {
    // Free text
  }
  return cause;
}

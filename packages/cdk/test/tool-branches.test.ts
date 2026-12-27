import { expect, test } from 'bun:test';
import { synthesize, toolTasks } from './helpers';

/* eslint-disable @typescript-eslint/no-explicit-any */

const { asl } = synthesize();

test.each(['yara', 'clamav', 'evidence-miner', 'log2timeline'])(
  'a successful %s branch outputs its tool name and status for the aggregator',
  (tool) => {
    const state = toolTasks(asl)[tool];
    expect(state.End).toBe(true);
    expect(state.ResultSelector).toEqual({ toolName: tool, status: 'success' });
    expect(state.OutputPath).toBe(state.ResultPath);
  }
);

test.each(['yara', 'clamav', 'evidence-miner', 'log2timeline'])(
  'a failed %s branch tells the aggregator why',
  (tool) => {
    const branch = asl.States.RunForensicTools.Branches.find(
      (b: any) => b.States[b.StartAt] === toolTasks(asl)[tool]
    );
    const [handler] = toolTasks(asl)[tool].Catch;
    expect(handler.ErrorEquals).toEqual(['States.ALL']);
    // The error as a whole, because it may lack its cause
    expect(handler.ResultPath).toBe('$.error');
    expect(branch.States[handler.Next]).toEqual({
      Type: 'Pass',
      Parameters: { toolName: tool, status: 'failed', 'error.$': '$.error' },
      End: true,
    });
  }
);

import { expect, test } from 'bun:test';
import {
  DEFAULT_RESOURCE_PROFILES,
  FORENSIC_TOOLS,
  adjustMemoryForCpu,
  calculateResourceAllocation,
  isValidFargateTaskSize,
} from '../src/config/resource-profiles';

const GB = 1024;

/** Every pair in the AWS table, as [cpu, smallest, largest, step] in GB (256 and 32768 are lists). */
const AWS_RANGES = [
  [512, 1, 4, 1],
  [1024, 2, 8, 1],
  [2048, 4, 16, 1],
  [4096, 8, 30, 1],
  [8192, 16, 60, 4],
  [16384, 32, 120, 8],
];
const AWS_PAIRS = new Set(['256/512', '256/1024', '256/2048', '32768/61440', '32768/122880', '32768/249856']);
for (const [cpu, min, max, step] of AWS_RANGES) {
  for (let gb = min; gb <= max; gb += step) AWS_PAIRS.add(`${cpu}/${gb * GB}`);
}

test('accepts exactly the pairs that Fargate accepts', () => {
  const accepted = new Set<string>();
  for (const cpu of [0, 128, 256, 512, 1024, 1536, 2048, 4096, 8192, 16384, 32768]) {
    for (let memory = 0; memory <= 250 * GB; memory += 256) {
      if (isValidFargateTaskSize(cpu, memory)) accepted.add(`${cpu}/${memory}`);
    }
  }
  expect([...accepted].sort()).toEqual([...AWS_PAIRS].sort());
  expect(isValidFargateTaskSize(2048, 4259)).toBe(false);
});

test('allocates a valid pair with at least the requested memory for every snapshot size', () => {
  for (const tool of FORENSIC_TOOLS) {
    const profile = DEFAULT_RESOURCE_PROFILES[tool];
    for (let size = 1; size <= 2000; size++) {
      const { cpu, memoryMb } = calculateResourceAllocation(tool, size);
      const wanted = Math.min(
        profile.baseMemoryMb + Math.floor((profile.memoryPer100Gb * size) / 100),
        profile.maxMemoryMb
      );
      expect(AWS_PAIRS).toContain(`${cpu}/${memoryMb}`);
      expect(memoryMb).toBeGreaterThanOrEqual(wanted);
    }
  }
});

test('takes a larger CPU size if the requested memory does not fit', () => {
  const profiles = {
    ...DEFAULT_RESOURCE_PROFILES,
    yara: { ...DEFAULT_RESOURCE_PROFILES.yara, baseCpu: 256, cpuPer100Gb: 0, baseMemoryMb: 9000, memoryPer100Gb: 0 },
  };
  expect(calculateResourceAllocation('yara', 8, profiles)).toMatchObject({ cpu: 2048, memoryMb: 9 * GB });
});

test('rounds memory up to the next step of the CPU size, up to its maximum', () => {
  expect(adjustMemoryForCpu(256, 1025)).toBe(2 * GB);
  expect(adjustMemoryForCpu(2048, 4259)).toBe(5 * GB);
  expect(adjustMemoryForCpu(8192, 17 * GB)).toBe(20 * GB);
  expect(adjustMemoryForCpu(8192, 61 * GB)).toBe(60 * GB);
  expect(() => adjustMemoryForCpu(1000, 2048)).toThrow('Invalid CPU value');
});

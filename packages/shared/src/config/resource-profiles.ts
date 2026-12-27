/**
 * Resource profiles for Fargate forensic tools
 *
 * Based on the design document's resource allocation matrix.
 * Resources scale with snapshot size for optimal performance.
 */
import { z } from 'zod';
import { ToolResourceConfig } from '../types/fargate';

/**
 * Supported forensic tools
 */
export const FORENSIC_TOOLS = ['yara', 'clamav', 'evidence-miner', 'log2timeline'] as const;
export type ForensicToolName = (typeof FORENSIC_TOOLS)[number];

/**
 * Resource profile schema for validation
 */
export const ResourceProfileSchema = z.object({
  /** Base CPU units (1024 = 1 vCPU) */
  baseCpu: z.number().min(256).max(16384),
  /** Base memory in MB */
  baseMemoryMb: z.number().min(512).max(122880),
  /** Additional CPU per 100GB of snapshot */
  cpuPer100Gb: z.number().min(0),
  /** Additional memory per 100GB of snapshot */
  memoryPer100Gb: z.number().min(0),
  /** Maximum CPU units */
  maxCpu: z.number().min(256).max(16384),
  /** Maximum memory in MB */
  maxMemoryMb: z.number().min(512).max(122880),
  /** Base timeout in minutes */
  baseTimeoutMinutes: z.number().min(1),
  /** Additional timeout per GB */
  timeoutPerGbMinutes: z.number().min(0),
  /** Maximum timeout in minutes */
  maxTimeoutMinutes: z.number().min(1),
  /** Whether tool failure should abort workflow */
  critical: z.boolean(),
});

/**
 * Default resource profiles per tool
 * Based on the design document's resource allocation matrix
 */
export const DEFAULT_RESOURCE_PROFILES: Record<ForensicToolName, ToolResourceConfig> = {
  yara: {
    baseCpu: 1024,           // 1 vCPU
    baseMemoryMb: 4096,      // 4 GB
    cpuPer100Gb: 512,        // +0.5 vCPU per 100GB
    memoryPer100Gb: 2048,    // +2 GB per 100GB
    maxCpu: 4096,            // 4 vCPU max
    maxMemoryMb: 16384,      // 16 GB max
    baseTimeoutMinutes: 10,
    timeoutPerGbMinutes: 0.5,
    maxTimeoutMinutes: 60,
    critical: true,
  },
  clamav: {
    baseCpu: 2048,           // 2 vCPU
    baseMemoryMb: 4096,      // 4 GB
    cpuPer100Gb: 512,        // +0.5 vCPU per 100GB
    memoryPer100Gb: 2048,    // +2 GB per 100GB
    maxCpu: 4096,            // 4 vCPU max
    maxMemoryMb: 16384,      // 16 GB max
    baseTimeoutMinutes: 15,
    timeoutPerGbMinutes: 1,
    maxTimeoutMinutes: 120,
    critical: false,         // Optional tool - failures don't abort workflow
  },
  'evidence-miner': {
    baseCpu: 2048,           // 2 vCPU
    baseMemoryMb: 8192,      // 8 GB
    cpuPer100Gb: 1024,       // +1 vCPU per 100GB
    memoryPer100Gb: 4096,    // +4 GB per 100GB
    maxCpu: 8192,            // 8 vCPU max
    maxMemoryMb: 32768,      // 32 GB max
    baseTimeoutMinutes: 20,
    timeoutPerGbMinutes: 1,
    maxTimeoutMinutes: 120,
    critical: true,
  },
  log2timeline: {
    baseCpu: 4096,           // 4 vCPU
    baseMemoryMb: 16384,     // 16 GB
    cpuPer100Gb: 2048,       // +2 vCPU per 100GB
    memoryPer100Gb: 8192,    // +8 GB per 100GB
    maxCpu: 16384,           // 16 vCPU max
    maxMemoryMb: 65536,      // 64 GB max
    baseTimeoutMinutes: 30,
    timeoutPerGbMinutes: 2,
    maxTimeoutMinutes: 240,
    critical: true,
  },
};

/** Memory sizes in MB from `minGb` to `maxGb` */
function memorySizes(minGb: number, maxGb: number, stepGb: number): number[] {
  const sizes: number[] = [];
  for (let gb = minGb; gb <= maxGb; gb += stepGb) {
    sizes.push(gb * 1024);
  }
  return sizes;
}

/**
 * Memory sizes in MB that Fargate accepts for each CPU size, in ascending order
 * https://docs.aws.amazon.com/AmazonECS/latest/developerguide/fargate-tasks-services.html#fargate-tasks-size
 */
const FARGATE_MEMORY_MB: Record<number, number[]> = {
  256: [512, 1024, 2048],
  512: memorySizes(1, 4, 1),
  1024: memorySizes(2, 8, 1),
  2048: memorySizes(4, 16, 1),
  4096: memorySizes(8, 30, 1),
  8192: memorySizes(16, 60, 4),
  16384: memorySizes(32, 120, 8),
  32768: [60 * 1024, 120 * 1024, 244 * 1024],
};

const FARGATE_CPU_VALUES = Object.keys(FARGATE_MEMORY_MB).map(Number);

/**
 * Calculated resource allocation for a specific task
 */
export interface ResourceAllocation {
  /** CPU units (1024 = 1 vCPU) */
  cpu: number;
  /** Memory in MB */
  memoryMb: number;
  /** Timeout in minutes */
  timeoutMinutes: number;
  /** Timeout in seconds */
  timeoutSeconds: number;
}

/**
 * Calculate resource allocation for a tool based on snapshot size
 *
 * @param tool - Tool name
 * @param snapshotSizeGb - Snapshot size in GB
 * @param profiles - Resource profiles (optional, uses defaults)
 * @returns Calculated resource allocation
 */
export function calculateResourceAllocation(
  tool: ForensicToolName,
  snapshotSizeGb: number,
  profiles: Record<ForensicToolName, ToolResourceConfig> = DEFAULT_RESOURCE_PROFILES
): ResourceAllocation {
  const config = profiles[tool];
  if (!config) {
    throw new Error(`Unknown tool: ${tool}`);
  }

  const scaleFactor = snapshotSizeGb / 100;

  const cpu = Math.min(
    config.baseCpu + Math.floor(config.cpuPer100Gb * scaleFactor),
    config.maxCpu
  );

  const memoryMb = Math.min(
    config.baseMemoryMb + Math.floor(config.memoryPer100Gb * scaleFactor),
    config.maxMemoryMb
  );

  const timeoutMinutes = Math.min(
    config.baseTimeoutMinutes + Math.floor(config.timeoutPerGbMinutes * snapshotSizeGb),
    config.maxTimeoutMinutes
  );

  // Take the smallest size with enough CPU that also offers enough memory
  const validCpu =
    FARGATE_CPU_VALUES.find(v => v >= cpu && adjustMemoryForCpu(v, memoryMb) >= memoryMb) ??
    FARGATE_CPU_VALUES[FARGATE_CPU_VALUES.length - 1];

  return {
    cpu: validCpu,
    memoryMb: adjustMemoryForCpu(validCpu, memoryMb),
    timeoutMinutes,
    timeoutSeconds: timeoutMinutes * 60,
  };
}

/**
 * Calculate resources for all tools for a given snapshot size
 *
 * @param snapshotSizeGb - Snapshot size in GB
 * @param profiles - Resource profiles (optional, uses defaults)
 * @returns Map of tool name to resource allocation
 */
export function calculateAllToolResources(
  snapshotSizeGb: number,
  profiles: Record<ForensicToolName, ToolResourceConfig> = DEFAULT_RESOURCE_PROFILES
): Record<ForensicToolName, ResourceAllocation> {
  const result: Record<ForensicToolName, ResourceAllocation> = {} as any;

  for (const tool of FORENSIC_TOOLS) {
    result[tool] = calculateResourceAllocation(tool, snapshotSizeGb, profiles);
  }

  return result;
}

/**
 * Check if a tool is critical (failure aborts workflow)
 *
 * @param tool - Tool name
 * @param profiles - Resource profiles (optional, uses defaults)
 * @returns Whether the tool is critical
 */
export function isToolCritical(
  tool: ForensicToolName,
  profiles: Record<ForensicToolName, ToolResourceConfig> = DEFAULT_RESOURCE_PROFILES
): boolean {
  return profiles[tool]?.critical ?? true;
}

/**
 * Get list of critical tools
 *
 * @param profiles - Resource profiles (optional, uses defaults)
 * @returns List of critical tool names
 */
export function getCriticalTools(
  profiles: Record<ForensicToolName, ToolResourceConfig> = DEFAULT_RESOURCE_PROFILES
): ForensicToolName[] {
  return FORENSIC_TOOLS.filter(tool => profiles[tool]?.critical);
}

/**
 * Get list of optional (non-critical) tools
 *
 * @param profiles - Resource profiles (optional, uses defaults)
 * @returns List of optional tool names
 */
export function getOptionalTools(
  profiles: Record<ForensicToolName, ToolResourceConfig> = DEFAULT_RESOURCE_PROFILES
): ForensicToolName[] {
  return FORENSIC_TOOLS.filter(tool => !profiles[tool]?.critical);
}

/**
 * Estimate total resource usage for a case
 *
 * @param snapshotSizeGb - Snapshot size in GB
 * @param profiles - Resource profiles (optional, uses defaults)
 * @returns Estimated resource usage summary
 */
export function estimateTotalResources(
  snapshotSizeGb: number,
  profiles: Record<ForensicToolName, ToolResourceConfig> = DEFAULT_RESOURCE_PROFILES
): {
  totalCpuMinutes: number;
  totalMemoryGbMinutes: number;
  maxConcurrentCpu: number;
  maxConcurrentMemoryMb: number;
  estimatedDurationMinutes: number;
} {
  const allocations = calculateAllToolResources(snapshotSizeGb, profiles);

  let totalCpuMinutes = 0;
  let totalMemoryGbMinutes = 0;
  let maxConcurrentCpu = 0;
  let maxConcurrentMemoryMb = 0;
  let maxTimeout = 0;

  for (const tool of FORENSIC_TOOLS) {
    const alloc = allocations[tool];
    totalCpuMinutes += (alloc.cpu / 1024) * alloc.timeoutMinutes;
    totalMemoryGbMinutes += (alloc.memoryMb / 1024) * alloc.timeoutMinutes;
    maxConcurrentCpu += alloc.cpu;
    maxConcurrentMemoryMb += alloc.memoryMb;
    maxTimeout = Math.max(maxTimeout, alloc.timeoutMinutes);
  }

  return {
    totalCpuMinutes,
    totalMemoryGbMinutes,
    maxConcurrentCpu,
    maxConcurrentMemoryMb,
    estimatedDurationMinutes: maxTimeout, // Parallel execution, so max timeout
  };
}

/**
 * Check if Fargate accepts a combination of CPU and memory
 *
 * @param cpu - CPU units
 * @param memoryMb - Memory in MB
 * @returns Whether the combination is valid
 */
export function isValidFargateTaskSize(cpu: number, memoryMb: number): boolean {
  return FARGATE_MEMORY_MB[cpu]?.includes(memoryMb) ?? false;
}

/**
 * Adjust memory to be valid for given CPU
 *
 * @param cpu - CPU units
 * @param requestedMemoryMb - Requested memory in MB
 * @returns The smallest valid memory that covers the request, or the maximum for this CPU
 */
export function adjustMemoryForCpu(cpu: number, requestedMemoryMb: number): number {
  const sizes = FARGATE_MEMORY_MB[cpu];
  if (!sizes) {
    throw new Error(`Invalid CPU value: ${cpu}`);
  }

  return sizes.find(size => size >= requestedMemoryMb) ?? sizes[sizes.length - 1];
}

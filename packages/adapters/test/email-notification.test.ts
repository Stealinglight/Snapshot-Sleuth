import { afterEach, beforeEach, expect, spyOn, test } from 'bun:test';
import { NotificationChannel, NotificationPriority } from '@snapshot-sleuth/shared';
import { AdapterFactory, EmailNotificationAdapter } from '../src';

const config = { fromAddress: 'from@example.com', toAddresses: ['to@example.com'] };
const notification = {
  channel: NotificationChannel.EMAIL,
  priority: NotificationPriority.URGENT,
  subject: 'Case CASE-1',
  message: 'Private body',
  metadata: {},
};

let logs: ReturnType<typeof spyOn>[];
beforeEach(() => {
  logs = (['log', 'info', 'warn', 'error', 'debug'] as const).map((level) =>
    spyOn(console, level).mockImplementation(() => {})
  );
});
afterEach(() => logs.forEach((log) => log.mockRestore()));

test('refuses to send email instead of only logging it', async () => {
  const adapter = new EmailNotificationAdapter(config);
  await expect(adapter.send(notification)).rejects.toThrow('not yet implemented');
  await expect(adapter.validateConfig()).rejects.toThrow('not yet implemented');
  for (const log of logs) expect(log).not.toHaveBeenCalled();
});

test('refuses an email channel when it is configured, not when the first message is due', () => {
  expect(() => AdapterFactory.createNotificationAdapter(NotificationChannel.EMAIL, config)).toThrow(
    'not yet implemented'
  );
});

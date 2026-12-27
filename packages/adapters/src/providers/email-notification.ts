/**
 * Email notification adapter (using AWS SES)
 *
 * Not implemented: every use fails, so that nobody relies on messages that are never sent.
 */
import {
  Notification,
  NotificationChannel,
  EmailConfig,
} from '@snapshot-sleuth/shared';
import { INotificationAdapter } from '../interfaces';

const NOT_IMPLEMENTED = 'Email notification adapter not yet implemented';

export class EmailNotificationAdapter implements INotificationAdapter {
  constructor(_config: EmailConfig) {}

  getChannel(): NotificationChannel {
    return NotificationChannel.EMAIL;
  }

  async send(_notification: Omit<Notification, 'id' | 'timestamp'>): Promise<void> {
    throw new Error(NOT_IMPLEMENTED);
  }

  async validateConfig(): Promise<boolean> {
    throw new Error(NOT_IMPLEMENTED);
  }
}

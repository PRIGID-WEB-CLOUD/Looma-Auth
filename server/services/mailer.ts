import nodemailer, { type Transporter } from 'nodemailer';
import type { AppConfig } from '../config.ts';
import type { DatabaseClient } from '../db/client.ts';
import { generateId } from './crypto.ts';

export interface TransactionalMail {
  to: string;
  subject: string;
  template: 'email_verification' | 'password_reset' | 'security_alert' | 'recovery_verification' | 'migration_invite';
  text: string;
  actionUrl?: string;
}

export class MailerService {
  private transporter: Transporter | null = null;

  constructor(
    private readonly config: AppConfig,
    private readonly db: DatabaseClient
  ) {
    if (config.smtpHost && !config.isTest) {
      this.transporter = nodemailer.createTransport({
        host: config.smtpHost,
        port: config.smtpPort,
        secure: config.smtpSecure,
        auth: config.smtpUser
          ? {
              user: config.smtpUser,
              pass: config.smtpPass,
            }
          : undefined,
      });
    }
  }

  async send(mail: TransactionalMail): Promise<{ id: string; status: string }> {
    const id = generateId('mail');
    let status: 'sent' | 'dev_captured' | 'failed' = 'dev_captured';
    let errorMessage: string | null = null;

    if (this.transporter) {
      try {
        await this.transporter.sendMail({
          from: this.config.smtpFrom,
          to: mail.to,
          subject: mail.subject,
          text: mail.text,
        });
        status = 'sent';
      } catch (err) {
        status = 'failed';
        errorMessage = err instanceof Error ? err.message : 'SMTP delivery failed';
      }
    }

    await this.db.query(
      `INSERT INTO smtp_outbox (id, recipient, subject, template, action_url, delivery_status, error_message)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [
        id,
        mail.to,
        mail.subject,
        mail.template,
        this.config.isProduction ? null : mail.actionUrl || null,
        status,
        errorMessage,
      ]
    );

    return { id, status };
  }
}

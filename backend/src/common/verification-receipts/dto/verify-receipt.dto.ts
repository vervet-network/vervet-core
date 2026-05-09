import { IsObject } from 'class-validator';

export class VerifyReceiptDto {
  @IsObject()
  receipt!: Record<string, unknown>;
}

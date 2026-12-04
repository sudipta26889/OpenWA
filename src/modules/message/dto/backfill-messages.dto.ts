import {
  ArrayMaxSize,
  ArrayNotEmpty,
  IsBoolean,
  IsInt,
  IsOptional,
  IsString,
  Matches,
  Max,
  MaxLength,
  Min,
} from 'class-validator';
import { ToStrictArray, ToStrictBoolean, ToStrictNumber } from '../../../common/utils/strict-boolean';
import { CHAT_ID_MAX_LENGTH, CHAT_JID_MESSAGE, CHAT_JID_PATTERN } from './send-message.dto';

export const BACKFILL_CHATS_MAX = 500;
export const BACKFILL_PER_CHAT_DEFAULT = 500;
export const BACKFILL_PER_CHAT_MAX = 2000;

/** Body of POST /sessions/:sessionId/messages/backfill (docs/designs/message-backfill.md). */
export class BackfillMessagesDto {
  /** Start of the window, epoch milliseconds, inclusive. */
  @ToStrictNumber()
  @IsInt()
  @Min(0)
  @Max(Number.MAX_SAFE_INTEGER)
  since!: number;

  /** End of the window, epoch milliseconds, exclusive. Default now. */
  @IsOptional()
  @ToStrictNumber()
  @IsInt()
  @Min(0)
  @Max(Number.MAX_SAFE_INTEGER)
  until?: number;

  /** Default: every chat with a message since `since`. */
  @IsOptional()
  @ToStrictArray()
  @ArrayNotEmpty()
  @ArrayMaxSize(BACKFILL_CHATS_MAX)
  @IsString({ each: true })
  @MaxLength(CHAT_ID_MAX_LENGTH, { each: true })
  @Matches(CHAT_JID_PATTERN, { each: true, message: CHAT_JID_MESSAGE })
  chatIds?: string[];

  @IsOptional()
  @ToStrictBoolean()
  @IsBoolean()
  includeMedia?: boolean;

  @IsOptional()
  @ToStrictBoolean()
  @IsBoolean()
  dryRun?: boolean;

  /** How many of a chat's newest messages are read. */
  @IsOptional()
  @ToStrictNumber()
  @IsInt()
  @Min(1)
  @Max(BACKFILL_PER_CHAT_MAX)
  perChatLimit?: number;
}

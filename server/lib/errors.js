// An error that is safe to show to the user: status + short code + plain message.
export class AppError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export const badRequest = (message) => new AppError(400, "BAD_REQUEST", message);

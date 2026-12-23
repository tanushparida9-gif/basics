import { createApp } from './app.mjs';
import { createConfig } from './config.mjs';

const config = createConfig();
const { app, db } = createApp(config);

const server = app.listen(config.port, config.host, () => {
  console.log(`Daybook listening on ${config.appOrigin} (${config.nodeEnv})`);
  if (!config.isProduction) {
    console.log('Development mode: emails are written to data/outbox/.');
  }
});

function shutdown(signal) {
  console.log(`Received ${signal}, shutting down cleanly.`);
  server.close(() => {
    try {
      db.close();
    } catch {
      // ignore
    }
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 5000).unref();
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

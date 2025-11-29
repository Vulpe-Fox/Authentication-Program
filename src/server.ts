import 'dotenv/config';
import app from './app';
import prisma from './prisma';

const port = process.env.PORT ?? 3000;

async function main() {
  // connect prisma
  await prisma.$connect();
  app.listen(port, () => {
    console.log(`Server listening on port ${port}`);
  });
}

main().catch((err) => {
  console.error('Server failed to start', err);
  process.exit(1);
});
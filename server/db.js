import {pool} from 'pg';
import {client} from 'pg';

// const pool = new Pool({
//   user: 'postgres',          // Your PostgreSQL username
//   host: 'localhost',         // Server hosting your database
//   database: 'your_database', // Name of your database
//   password: 'your_password', // Your PostgreSQL password
//   port: 5432,                // Default PostgreSQL port
// });

const connectionString = 'postgresql://username:password@localhost:5432/your_database_name';

const client = new client({
  connnectionString: connectionString,
});

client.connect()
  .then(() => console.log('Connected to PostgreSQL database'))
  .catch(err => console.error('Connection error', err.stack));

module.exports = {
  query: (text, params) => client.query(text, params),
};
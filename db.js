const mysql = require('mysql2');

const connection = mysql.createPool({
    host: 'mysql.trafficcounting.com',
    port: '3306',
    user: 'trafficcounting',
    password: '7w%ln2E1ow5&fgrG',
    database: 'tcs_prod',
    waitForConnections: true,
    multipleStatements: true,
    connectionLimit: 10,
    queueLimit: 0
});

// Connect to MySQL
connection.getConnection((err, con) => {
    if (err) {
        console.error('Error connecting to MySQL:', err.message);
    } else {
        console.log('Connected to MySQL database via pool!');
        con.release(); // release to pool
    }
});

module.exports = connection;

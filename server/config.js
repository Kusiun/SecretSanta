import { readFileSync } from "node:fs";

export function dbOptions() {
    const env = process.env;

    return {
        host: env.DB_HOST,
        port: Number(env.DB_PORT || 3306),
        user: env.DB_USER,
        password: env.DB_PASSWORD,
        database: env.DB_NAME,

        allowPublicKeyRetrieval:
            Boolean(env.RAILWAY_PROJECT_ID) &&
            env.DB_HOST.endsWith(".railway.internal"),

        charset: "utf8mb4",
        timezone: "Z",
        dateStrings: true,
        waitForConnections: true,
        connectionLimit: 10,
        queueLimit: 100,

        ...(env.DB_SSL === "true"
            ? {
                ssl: {
                    rejectUnauthorized: true,
                    ...(env.DB_SSL_CA_PATH
                        ? {
                            ca: readFileSync(
                                env.DB_SSL_CA_PATH,
                                "utf8"
                            )
                        }
                        : {})
                }
            }
            : {})
    };
}

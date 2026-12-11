const net = require("node:net");

const server = net.createServer();

server.once("error", (error) => {
  if (error.code === "EADDRINUSE") {
    console.error(
      "Frontend cannot start: port 3000 is already occupied. " +
        "Stop the existing process using port 3000 before restarting the frontend.",
    );
  } else {
    console.error(`Could not check frontend port 3000: ${error.message}`);
  }
  process.exitCode = 1;
});

server.listen(3000, () => {
  server.close();
});

import "./config/config.js";

import express from "express";

const app = express();
const PORT = process.env.PORT;

app.listen(PORT, () => {
  console.log(`app listining to the port ${PORT}`);
});

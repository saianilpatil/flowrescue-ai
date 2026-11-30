import express from "express";
import { calculate } from "./calculator.js";

const app = express();

app.get("/calculate", (req, res) => {
  const expression = req.query.expression;
  const result = calculate(expression);
  res.json({ result });
});

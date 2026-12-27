import { generateText } from "ai";

// const sendEmail = tool({ description: "commented out" });
/* tool({ description: "also commented out" }) */
export const help = "call tool({ ... }) to make a tool";
export const tmpl = `wrap with tool(${"x"}) later`;
export const re = /tool\(/;
export const ask = () => generateText({ model: "m", prompt: "hi" });

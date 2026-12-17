import { render, screen } from "@testing-library/react";
import App from "./App";

test("renders the platform title", () => {
  render(<App />);
  expect(screen.getByRole("heading", { name: "Security Operations Platform" })).toBeInTheDocument();
});

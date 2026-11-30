const result = 2 + 2;
cat > samples/rules-safe.js <<'EOF'
const result = 2 + 2;

const element = document.createElement("p");
element.textContent = location.hash;

const command = ["echo", "hello"];

console.log(result, command);


function SeverityTag ({ severity }) {
    const colorMap = {
        critical: 'red',
        high: 'magenta',
        medium: 'yellow',
        low: 'green',
    };

    return (
        <span className = {`bx--tag bx--tag--$(colorMap[severity]})`}>{severity}</span>
    );
}
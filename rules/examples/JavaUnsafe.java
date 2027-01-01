// UNSAFE examples for testing the rules. Do not run or copy this code.
// "ruleid" names the rule that must report the next line.
import java.io.*;
import java.nio.file.*;
import java.sql.*;
import java.util.Scanner;
import javax.script.*;
import javax.servlet.http.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
public class JavaUnsafe extends HttpServlet {
    private Connection db;
    private JdbcTemplate jdbc;

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        Statement statement = db.createStatement();
        // ruleid: java-sql-injection
        ResultSet rows = statement.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
        StringBuilder sql = new StringBuilder("DELETE FROM users WHERE name = '");
        sql.append(name).append("'");
        // ruleid: java-sql-injection
        db.createStatement().executeUpdate(sql.toString());
        // ruleid: java-sql-injection
        db.prepareStatement(String.format("SELECT * FROM users WHERE name = '%s'", name));

        // ruleid: java-command-injection
        Runtime.getRuntime().exec("ping " + name);
        // ruleid: java-command-injection
        new ProcessBuilder("cmd.exe", "/c", "ping " + name).start();
        // ruleid: java-command-injection
        Runtime.getRuntime().exec(new String[]{"sh", "-c", "ping " + name});

        ScriptEngine engine = new ScriptEngineManager().getEngineByName("javascript");
        // ruleid: java-code-injection
        engine.eval(name);

        // ruleid: java-path-traversal
        new FileInputStream("files/" + name).close();
        File file = new File("files", name);
        // ruleid: java-path-traversal
        Files.readAllBytes(file.toPath());

        PrintWriter out = response.getWriter();
        // ruleid: java-xss
        out.println("<h1>" + name + "</h1>");
        // ruleid: java-xss
        response.getWriter().write(name);

        ObjectInputStream in = new ObjectInputStream(request.getInputStream());
        // ruleid: java-unsafe-loading
        in.readObject();
    }

    @GetMapping("/user/{name}")
    public String user(@PathVariable("name") String name, @RequestParam String city) throws Exception {
        // ruleid: java-sql-injection
        jdbc.queryForList("SELECT * FROM users WHERE city = '" + city + "'");
        // ruleid: java-path-traversal
        Files.readString(Paths.get("files").resolve(name));
        // ruleid: java-xss
        return "<h1>" + name + "</h1>";
    }

    public static void main(String[] args) throws Exception {
        Scanner scanner = new Scanner(System.in);
        String host = scanner.nextLine();
        // ruleid: java-command-injection
        Runtime.getRuntime().exec("ping " + host);
    }
}

// SAFE examples for testing the rules. No rule may report this file.
import java.io.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.sql.*;
import javax.servlet.http.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.util.HtmlUtils;

@RestController
public class JavaSafe extends HttpServlet {
    private Connection db;
    private JdbcTemplate jdbc;

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        PreparedStatement statement = db.prepareStatement("SELECT * FROM users WHERE name = ?");
        statement.setString(1, name);
        statement.executeQuery();
        int number = Integer.parseInt(request.getParameter("number"));
        db.createStatement().executeQuery("SELECT * FROM users LIMIT " + number);
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update(name.getBytes());

        new ProcessBuilder("ping", name).start();
        Runtime.getRuntime().exec(new String[]{"ping", name});
        Runtime.getRuntime().exec("hostname");

        Path folder = Paths.get("files").toAbsolutePath().normalize();
        Path file = folder.resolve(name).normalize();
        if (!file.startsWith(folder)) {
            throw new SecurityException("Wrong folder");
        }
        Files.readAllBytes(file);
        response.getWriter().println("<h1>" + HtmlUtils.htmlEscape(name) + "</h1>");
        System.out.println("User " + name);
    }

    @GetMapping("/user/{id}")
    public String user(@PathVariable("id") int id, @RequestParam("city") String city) {
        jdbc.queryForList("SELECT * FROM users WHERE city = ?", city);
        return "<h1>" + id + "</h1>";
    }

    public static void main(String[] args) throws Exception {
        new FileInputStream(args[0]).close();
    }
}

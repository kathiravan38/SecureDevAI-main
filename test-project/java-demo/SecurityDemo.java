import java.security.MessageDigest;

public class SecurityDemo {
    public static void main(String[] args) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        System.out.println(md);
    }
}

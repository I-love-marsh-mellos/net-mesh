import com.ilmm.mesh.Main;

public class TestNode {
    public static void main(String[] args) throws Exception {
        args = new String[]{
                "--type=node", "--conf=node1-data"
        };

        Main.main(args);
    }
}
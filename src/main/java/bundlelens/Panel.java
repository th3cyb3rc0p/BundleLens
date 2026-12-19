package bundlelens;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.editor.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.awt.*;
import java.io.File;
import java.nio.file.Path;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.*;
import javax.swing.*;
import javax.swing.event.*;
import javax.swing.table.*;
import static bundlelens.Index.*;

final class Panel extends JPanel {
    interface Actions {
        void diagnostic(String stage,Throwable failure);
        void watch(boolean enabled);
        void loadMap();
        void freeze();
        void clear();
        void export(Snapshot snapshot,Path dest,boolean json);
    }
    final JButton load=new JButton("Import site map");
    final JButton freeze=new JButton("Set baseline");
    final JButton export=new JButton("Export…");
    final JButton clear=new JButton("Clear…");
    final JCheckBox watch=new JCheckBox("Watch in scope",true);
    final JCheckBox focus=new JCheckBox("Review highlights");
    final JTextField query=new JTextField(19);
    final JTabbedPane tabs=new JTabbedPane();
    final JLabel totals=new JLabel();
    final JLabel status=new JLabel("Set Burp target scope, then browse or import captured traffic. BundleLens sends no requests.");
    final JLabel caption=new JLabel();
    final JTextArea markers=new JTextArea(4,62);
    final JLabel baseline=new JLabel("No baseline");
    final Map<Section,Grid> grids=new EnumMap<>(Section.class);
    private Snapshot snapshot=new Index().snapshot(0);
    private final Actions actions;
    private final Frame frame;
    private final javax.swing.Timer debounce=new javax.swing.Timer(180,e->filter());
    private SwingWorker<List<Line>,Void> search;
    private boolean disposed;
    private final String[] guidance={
        "Highlight multiple versions or identical bytes at other URLs. Select a row for its SHA-384 digest.",
        "Highlight mixed results or differences. A comparison requires both the page and the script.",
        "Highlight maps with embedded content. No original paths or source text are retained.",
        "Highlight multiple version labels for a library on one origin. Banners and map hints are unverified.",
        "Highlight new scripts or changes since the baseline. Recapture the same URLs after a deployment.",
        "Highlight pages that reached the tag limit. Only static script elements are counted.",
        "Structural counts only. Field names and scalar values are discarded.",
        "Only synthetic markers generated here are tested. Empty results do not establish absence of sensitive data."};
    Panel(Actions actions,Frame frame,UserInterface burp) {
        super(new BorderLayout(8,8));
        this.actions=actions;this.frame=frame;
        debounce.setRepeats(false);
        setBorder(BorderFactory.createEmptyBorder(9,12,8,12));
        JLabel brand=new JLabel("BundleLens");
        brand.setFont(brand.getFont().deriveFont(Font.BOLD,brand.getFont().getSize2D()+5));
        var top=new JPanel();
        top.setLayout(new BoxLayout(top,BoxLayout.Y_AXIS));
        top.add(line(brand,Box.createHorizontalStrut(10),watch,load,freeze,export,clear));
        totals.setFont(totals.getFont().deriveFont(Font.BOLD));
        top.add(line(totals));
        top.add(line(new JLabel("Filter"),query,focus,Box.createHorizontalStrut(8),baseline));
        add(top,BorderLayout.NORTH);
        for(Section s:Section.values()) {
            Grid grid=new Grid(s,burp);grids.put(s,grid);
            if(s==Section.MARKERS) {
                var page=new JPanel(new BorderLayout(4,5));
                var head=new JPanel(new BorderLayout(4,3));
                head.add(new JLabel("Copy a test marker into your own staging fixture, then capture its response. Clear rotates all markers."),BorderLayout.NORTH);
                markers.setEditable(false);markers.setFont(new Font(Font.MONOSPACED,Font.PLAIN,13));markers.setMargin(new Insets(4,10,4,10));
                head.add(new JScrollPane(markers));page.add(head,BorderLayout.NORTH);page.add(grid.split);
                tabs.addTab(s.label,page);
            } else tabs.addTab(s.label,grid.split);
        }
        add(tabs);
        var foot=new JPanel(new GridLayout(2,1,0,5));foot.add(caption);foot.add(status);
        add(foot,BorderLayout.SOUTH);
        watch.setToolTipText("Controls live capture and, in Professional, passive audit reports. Manual imports remain available.");
        watch.addActionListener(e->actions.watch(watch.isSelected()));
        load.addActionListener(e->actions.loadMap());
        freeze.addActionListener(e->{
            if(snapshot.frozen()==null || JOptionPane.showConfirmDialog(parent(),"Replace the session baseline with current scripts?",
                    "BundleLens",JOptionPane.YES_NO_OPTION)==JOptionPane.YES_OPTION)actions.freeze();
        });
        clear.addActionListener(e->{
            if(JOptionPane.showConfirmDialog(parent(),"Clear the BundleLens session and its baseline? Burp traffic will be unchanged.",
                    "BundleLens",JOptionPane.YES_NO_OPTION)==JOptionPane.YES_OPTION) {
                query.setText("");focus.setSelected(false);actions.clear();
            }
        });
        export.addActionListener(e->save());
        focus.addActionListener(e->filter());
        tabs.addChangeListener(e->filter());
        query.getDocument().addDocumentListener(new DocumentListener(){
            public void insertUpdate(DocumentEvent e){scheduleFilter();}
            public void removeUpdate(DocumentEvent e){scheduleFilter();}
            public void changedUpdate(DocumentEvent e){scheduleFilter();}
        });
        update(snapshot);
    }
    private Component parent(){return frame==null?this:frame;}
    private static JPanel line(Component... items) {
        var bar=new JPanel(new FlowLayout(FlowLayout.LEADING,6,3));
        for(var item:items)bar.add(item);
        return bar;
    }
    void update(Snapshot s) {
        if(disposed)return;
        snapshot=s;
        totals.setText(s.stats());
        freeze.setEnabled(s.scripts()>0);
        freeze.setText(s.frozen()==null?"Set baseline":"Replace baseline");
        baseline.setText(s.frozen()==null?"No baseline":"Baseline   "+s.frozen().truncatedTo(ChronoUnit.SECONDS));
        for(Section section:Section.values()){
            String title=section.label+"  "+s.tables().get(section).size();
            if(!title.equals(tabs.getTitleAt(section.ordinal())))tabs.setTitleAt(section.ordinal(),title);
            if(tabs.getSelectedIndex()!=section.ordinal())grids.get(section).invalidateRows();
        }
        filter();
    }
    void dispose() {
        disposed=true;
        cancelSearch();
        for(Grid grid:grids.values())grid.invalidateRows();
        snapshot=new Index().snapshot(0);
    }
    private void cancelSearch() {
        debounce.stop();
        if(search!=null){search.cancel(true);search=null;}
    }
    private void scheduleFilter() {
        cancelSearch();
        if(!disposed)debounce.restart();
    }
    private void filter() {
        cancelSearch();
        if(disposed||tabs.getSelectedIndex()<0)return;
        Section section=Section.values()[tabs.getSelectedIndex()];
        String q=query.getText().strip().toLowerCase(Locale.ROOT);
        boolean highlights=focus.isSelected();
        List<Line> all=snapshot.tables().get(section);
        if(all.isEmpty()||(!highlights&&q.isEmpty())) {
            showRows(section,all,all.size());
            return;
        }
        // The worker sees immutable rows only. A newer query, tab or snapshot retires it.
        search=new SwingWorker<>() {
            @Override protected List<Line> doInBackground() {
                List<Line> result=new ArrayList<>();
                for(Line row:all) {
                    if(isCancelled())return List.of();
                    if((!highlights||row.attention())&&(q.isEmpty()||matches(row,section,q)))result.add(row);
                }
                return List.copyOf(result);
            }
            @Override protected void done() {
                if(disposed||search!=this||isCancelled())return;
                search=null;
                try {showRows(section,get(),all.size());}
                catch(CancellationException ignored) { /* replaced by a newer filter */ }
                catch(InterruptedException ex) {Thread.currentThread().interrupt();}
                catch(ExecutionException | RuntimeException ex) {
                    actions.diagnostic("table search",ex);
                    status.setText("Search failed. See the extension error log.");
                }
            }
        };
        search.execute();
    }
    private void showRows(Section section,List<Line> visible,int total) {
        grids.get(section).replace(visible);
        caption.setText(visible.size()+" / "+total+"   ·   "+guidance[section.ordinal()]);
    }
    private static boolean matches(Line r,Section section,String q) {
        for(int i=0;i<section.columns.size();i++)if(String.valueOf(r.cell(i)).toLowerCase(Locale.ROOT).contains(q))return true;
        return false;
    }
    private void save() {
        var fc=new JFileChooser();
        fc.setDialogTitle("BundleLens · Export all retained records with URL aliases");
        JComboBox<String> kind=new JComboBox<>(new String[]{"HTML report","JSON data"});
        fc.setAccessory(kind);
        fc.setSelectedFile(new File("BundleLens"));
        if(fc.showSaveDialog(parent())!=JFileChooser.APPROVE_OPTION)return;
        boolean json=kind.getSelectedIndex()==1;
        String ending=json?".json":".html";
        Path chosen=fc.getSelectedFile().toPath();
        Path dest=chosen.toString().toLowerCase(Locale.ROOT).endsWith(ending)?chosen:Path.of(chosen+ending);
        if(dest.toFile().exists() && JOptionPane.showConfirmDialog(parent(),"Replace this report?","BundleLens",
                JOptionPane.YES_NO_OPTION)!=JOptionPane.YES_OPTION)return;
        actions.export(snapshot,dest,json);
    }
    static final class Grid extends AbstractTableModel {
        final Section section;
        List<Line> items=List.of();
        final JTable table;
        final RawEditor detail;
        private String shown;
        final JSplitPane split;
        private String keep;
        Grid(Section section,UserInterface burp) {
            this.section=section;table=new JTable(this);
            table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
            table.setAutoCreateRowSorter(true);
            table.setFillsViewportHeight(true);
            table.setRowHeight(Math.max(25,table.getFont().getSize()+10));
            table.setShowGrid(false);
            table.setIntercellSpacing(new Dimension(8,0));
            table.setSelectionBackground(new Color(23,97,101));table.setSelectionForeground(Color.WHITE);
            table.setPreferredScrollableViewportSize(new Dimension(870,260));
            for(int c=0;c<getColumnCount();c++) {
                int width=c==0?300:section==Section.INTEGRITY&&c==1?260:115;
                table.getColumnModel().getColumn(c).setPreferredWidth(width);
            }
            detail=burp.createRawEditor(EditorOptions.READ_ONLY,EditorOptions.WRAP_LINES);
            var rows=new JScrollPane(table);rows.setColumnHeaderView(table.getTableHeader());
            split=new JSplitPane(JSplitPane.VERTICAL_SPLIT,rows,detail.uiComponent());
            split.setBorder(null);split.setResizeWeight(.60);
            table.getSelectionModel().addListSelectionListener(e->{if(!e.getValueIsAdjusting())show();});
        }
        Line selected(){
            int n=table.getSelectedRow();
            if(n<0||n>=table.getRowCount()) return null;
            int i=table.convertRowIndexToModel(n);
            return i>=0 && i<items.size()?items.get(i):null;
        }
        void show(){
            Line row=selected();
            if(row!=null)keep=row.key();
            String msg=row==null?section==Section.CHANGES?"Set a baseline and recapture scripts to compare releases.":
                    "No matching records. Check the filter or import existing in-scope traffic.":row.details();
            if(!msg.equals(shown)){
                detail.setContents(ByteArray.byteArray(msg.getBytes(StandardCharsets.UTF_8)));
                detail.setCaretPosition(0);
                shown=msg;
            }
        }
        void invalidateRows(){if(!items.isEmpty())replace(List.of());}
        void replace(List<Line> rows) {
            String old=selected()==null?keep:selected().key();
            items=rows;fireTableDataChanged();
            if(!items.isEmpty()){
                int n=0;
                for(int i=0;i<items.size();i++)if(items.get(i).key().equals(old)){n=table.convertRowIndexToView(i);break;}
                table.setRowSelectionInterval(n,n);
            }
            show();
        }
        @Override public int getRowCount(){return items.size();}
        @Override public int getColumnCount(){return section.columns.size();}
        @Override public String getColumnName(int col){return section.columns.get(col);}
        @Override public Class<?> getColumnClass(int col){
            if(section==Section.SCRIPTS && col>=1 && col<=3 || section==Section.PAGES && col>=1 && col<=4 || section==Section.JSON && col>0)
                return Integer.class;
            return Object.class;
        }
        @Override public Object getValueAt(int row,int col){return items.get(row).cell(col);}
    }
}

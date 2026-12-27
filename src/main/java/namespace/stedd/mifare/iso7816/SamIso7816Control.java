package namespace.stedd.mifare.iso7816;

import namespace.stedd.data.adapter.Notify;
import namespace.stedd.data.type.ExoCollection;
import namespace.stedd.data.type.ExoNumber;
import namespace.stedd.mifare.CmdSystem;
import namespace.stedd.mifare.MifareReader;
import namespace.stedd.mifare.type.SamAnswer;
import namespace.stedd.mifare.type.SamResetType;

import java.util.Arrays;

import static namespace.stedd.mifare.iso7816.SamIso7816Command.*;

/**
 * Обмен данными с SAM-модулем и с контактными картами стандарта ISO7816.
 * @author Namespace Stedd
 */
public class SamIso7816Control extends CmdSystem {

    /**
     * Создание центра обмена данными с SAM-модулем и с контактными картами стандарта ISO7816.
     * @author Namespace Stedd
     * @param reader считыватель Mifare.
     */
    public SamIso7816Control(MifareReader reader) {
        super(reader);
    }

    /**
     * Остановка для карты ISO14443A через SAM.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer haltASam(byte lc) {
        return this.getSamData(SAMHaltA, true, (byte) Math.clamp(lc, 0, 3));
    }

    /**
     * Остановка для карты ISO14443A через SAM.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @return успех остановки
     */
    public boolean haltA(byte lc) {
        return this.haltASam(lc).isOk();
    }

    /**
     * Запросить текущее состояние холдеров.
     * @author Namespace Stedd
     * @param numHolder номер холдера = 1, 2... (0 - особое значение)
     * @return ответ при работе с SAM-модулем
     */
    @Notify("Работает только для считывателей с детектором контакта - c холдерами на отдельной плате!!!")
    public SamAnswer getHoldersInfoSam(byte numHolder) {
        return this.getSamData(ISO7816GetHoldersInfo, true, numHolder);
    }

    /**
     * Запросить текущее состояние холдеров.
     * @author Namespace Stedd
     * @return информация о холдерах
     */
    @Notify("Работает только для считывателей с детектором контакта - c холдерами на отдельной плате!!!")
    public HoldersInfo getHoldersInfo() {
        return HoldersInfo.of(this.getHoldersInfoSam((byte) 0x00).getData());
    }

    /**
     * Запросить текущее состояние холдера.
     * @author Namespace Stedd
     * @param numHolder номер холдера = 1, 2...
     * @return ответ при работе с SAM-модулем
     */
    @Notify("Работает только для считывателей с детектором контакта - c холдерами на отдельной плате!!!")
    public HolderState getHolderState(int numHolder) {
        return HolderState.of(numHolder, this.getHoldersInfoSam((byte) numHolder).getData());
    }

    /**
     * Смена рабочего SAM-модуля / Смена рабочей контактной карты.
     * @author Namespace Stedd
     * @param deactivateLastCard выключить предыдущую рабочую контактную карту
     * @param sendATR выдать ATR контактной карты, назначенной рабочей
     * @param numHolder номер холдера = 1, 2... (0 - особое значение)
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer setCurrentHolderSam(boolean deactivateLastCard, boolean sendATR, byte numHolder) {
        // Формирование опций и номера холдера
        // Первоначально 11 из-за отсутствия wt10 и fd
        byte optionsNum = getOptionsNum((byte) 0b00, deactivateLastCard, sendATR, numHolder);
        // Получение ответа
        return this.getSamData(SAMSetCurrentHolder, true, optionsNum);
    }

    /**
     * Смена рабочего SAM-модуля / Смена рабочей контактной карты.
     * @author Namespace Stedd
     * @param deactivateLastCard выключить предыдущую рабочую контактную карту
     * @param sendATR выдать ATR контактной карты, назначенной рабочей
     * @param numHolder номер холдера = 1, 2... (0 - особое значение)
     * @return информация об ATR при sendATR = true
     */
    public byte[] setCurrentHolder(boolean deactivateLastCard, boolean sendATR, byte numHolder) {
        byte[] data = this.setCurrentHolderSam(deactivateLastCard, sendATR, numHolder).getData();
        return sendATR ? Arrays.copyOfRange(data, 2, data.length) : new byte[0];
    }

    /**
     * Смена рабочего SAM-модуля / Смена рабочей контактной карты.
     * @author Namespace Stedd
     * @param fd значение PPS1, отличное от глобального байта TA1
     *           (ISO 7816-3, п.9.2, п.8.3)
     * @param deactivateLastCard выключить предыдущую рабочую контактную карту
     * @param sendATR выдать ATR контактной карты, назначенной рабочей
     * @param numHolder номер холдера = 1, 2... (0 - особое значение)
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer setCurrentHolderSam(byte fd, boolean deactivateLastCard, boolean sendATR, byte numHolder) {
        // Формирование опций и номера холдера
        // Первоначально 01 из-за присутствия только fd
        byte optionsNum = getOptionsNum((byte) 0b01, deactivateLastCard, sendATR, numHolder);
        // Получение ответа
        return this.getSamData(SAMSetCurrentHolder, true, optionsNum, fd);
    }

    /**
     * Смена рабочего SAM-модуля / Смена рабочей контактной карты.
     * @author Namespace Stedd
     * @param fd значение PPS1, отличное от глобального байта TA1
     *           (ISO 7816-3, п.9.2, п.8.3)
     * @param deactivateLastCard выключить предыдущую рабочую контактную карту
     * @param sendATR выдать ATR контактной карты, назначенной рабочей
     * @param numHolder номер холдера = 1, 2... (0 - особое значение)
     * @return информация об ATR при sendATR = true
     */
    public byte[] setCurrentHolder(byte fd, boolean deactivateLastCard, boolean sendATR, byte numHolder) {
        byte[] data = this.setCurrentHolderSam(fd, deactivateLastCard, sendATR, numHolder).getData();
        return sendATR ? Arrays.copyOfRange(data, 2, data.length) : new byte[0];
    }

    /**
     * Смена рабочего SAM-модуля / Смена рабочей контактной карты.
     * @author Namespace Stedd
     * @param wt10 нестандартное время ожидания ATR
     *             (ISO 7816-3, п.8.1) (255 = RFU)
     * @param deactivateLastCard выключить предыдущую рабочую контактную карту
     * @param sendATR выдать ATR контактной карты, назначенной рабочей
     * @param numHolder номер холдера = 1, 2... (0 - особое значение)
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer setCurrentHolderSam(int wt10, boolean deactivateLastCard, boolean sendATR, byte numHolder) {
        // Формирование опций и номера холдера
        // Первоначально 10 из-за присутствия только wt10
        byte optionsNum = getOptionsNum((byte) 0b10, deactivateLastCard, sendATR, numHolder);
        // Приведение wt10 к десяткам миллисекунд
        wt10 /= 10;
        // Получение ответа
        return this.getSamData(SAMSetCurrentHolder, true, optionsNum, (byte) wt10);
    }

    /**
     * Смена рабочего SAM-модуля / Смена рабочей контактной карты.
     * @author Namespace Stedd
     * @param wt10 нестандартное время ожидания ATR
     *             (ISO 7816-3, п.8.1) (255 = RFU)
     * @param deactivateLastCard выключить предыдущую рабочую контактную карту
     * @param sendATR выдать ATR контактной карты, назначенной рабочей
     * @param numHolder номер холдера = 1, 2... (0 - особое значение)
     * @return информация об ATR при sendATR = true
     */
    public byte[] setCurrentHolder(int wt10, boolean deactivateLastCard, boolean sendATR, byte numHolder) {
        byte[] data = this.setCurrentHolderSam(wt10, deactivateLastCard, sendATR, numHolder).getData();
        return sendATR ? Arrays.copyOfRange(data, 2, data.length) : new byte[0];
    }

    /**
     * Смена рабочего SAM-модуля / Смена рабочей контактной карты.
     * @author Namespace Stedd
     * @param wt10 нестандартное время ожидания ATR
     *             (ISO 7816-3, п.8.1) (255 = RFU)
     * @param fd значение PPS1, отличное от глобального байта TA1
     *           (ISO 7816-3, п.9.2, п.8.3)
     * @param deactivateLastCard выключить предыдущую рабочую контактную карту
     * @param sendATR выдать ATR контактной карты, назначенной рабочей
     * @param numHolder номер холдера = 1, 2... (0 - особое значение)
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer setCurrentHolderSam(int wt10, byte fd, boolean deactivateLastCard, boolean sendATR, byte numHolder) {
        // Формирование опций и номера холдера
        // Первоначально 11 из-за присутствия wt10 и fd
        byte optionsNum = getOptionsNum((byte) 0b11, deactivateLastCard, sendATR, numHolder);
        // Приведение wt10 к десяткам миллисекунд
        wt10 /= 10;
        // Получение ответа
        return this.getSamData(SAMSetCurrentHolder, true, optionsNum, (byte) wt10, fd);
    }

    /**
     * Смена рабочего SAM-модуля / Смена рабочей контактной карты.
     * @author Namespace Stedd
     * @param wt10 нестандартное время ожидания ATR
     *             (ISO 7816-3, п.8.1) (255 = RFU)
     * @param fd значение PPS1, отличное от глобального байта TA1
     *           (ISO 7816-3, п.9.2, п.8.3)
     * @param deactivateLastCard выключить предыдущую рабочую контактную карту
     * @param sendATR выдать ATR контактной карты, назначенной рабочей
     * @param numHolder номер холдера = 1, 2... (0 - особое значение)
     * @return информация об ATR при sendATR = true
     */
    public byte[] setCurrentHolder(int wt10, byte fd, boolean deactivateLastCard, boolean sendATR, byte numHolder) {
        byte[] data = this.setCurrentHolderSam(wt10, fd, deactivateLastCard, sendATR, numHolder).getData();
        return sendATR ? Arrays.copyOfRange(data, 2, data.length) : new byte[0];
    }

    /**
     * Получение номера рабочего SAM-модуля / Получение номера рабочей контактной карты.
     * @author Namespace Stedd
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer getCurrentHolderSam() {
        return this.getSamData(SAMGetCurrentHolder, true);
    }

    /**
     * Получение номера рабочего SAM-модуля / Получение номера рабочей контактной карты.
     * @author Namespace Stedd
     * @return номер модуля от 1 до 4 (если нет SAM-модуля ни в одном из холдеров, то NumSAM = 0)
     */
    public int getCurrentHolder() {
        return this.getCurrentHolderSam().getData()[1];
    }

    /**
     * Выполнение команды в формате APDU.
     * @author Namespace Stedd
     * @param sendData команда
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer apduSam(byte[] sendData) {
        SamAnswer samAnswer = this.getSamData(SAMAPDU, true, ExoCollection.mergeArrays(
                ExoNumber.toByteArray((short) sendData.length),
                sendData
        ));
        byte[] restructuredData = ExoCollection.mergeArrays(new byte[] {
                samAnswer.getAck().getCode(),   // Код ответа
                samAnswer.getData()[2],   // Код SW1 в данных ответа
                samAnswer.getData()[3]   // Код SW2 в данных ответа
        }, samAnswer.getData());
        return SamAnswer.of(restructuredData);
    }

    /**
     * Выполнение команды в формате APDU.
     * @author Namespace Stedd
     * @param sendData команда
     * @return ответ, в том числе SW1 и SW2 // TODO:!!!
     */
    public byte[] apdu(byte[] sendData) {
        byte[] data = this.apduSam(sendData).getData();
        return Arrays.copyOfRange(data, 2, data.length);
    }

    /**
     * Выполнение сброса (рестарт) SAM / Выполнение сброса (рестарт) контактной карты.
     * @author Namespace Stedd
     * @param type тип сброса при работе с SAM-модулем
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer resetKillAuthSam(SamResetType type) {
        // 0x436587 – проверочный код
        return this.getSamData(SAMResetKillAuth, true, type.getCode(), (byte) 0x43, (byte) 0x65, (byte) 0x87);
    }

    /**
     * Выполнение сброса (рестарт) SAM / Выполнение сброса (рестарт) контактной карты.
     * @author Namespace Stedd
     * @param type тип сброса при работе с SAM-модулем
     * @return успех сброса
     */
    public boolean resetKillAuth(SamResetType type) {
        return this.resetKillAuthSam(type).isOk();
    }

    /**
     * Смена рабочего SAM-модуля / Смена рабочей контактной карты.
     * @author Namespace Stedd
     * @param wt10AndFdStartBits начальные биты присутствия параметров wt10 и fd
     * @param deactivateLastCard выключить предыдущую рабочую контактную карту
     * @param sendATR выдать ATR контактной карты, назначенной рабочей
     * @param numHolder номер холдера = 1, 2... (0 - особое значение)
     * @return ответ при работе с SAM-модулем
     */
    private static byte getOptionsNum(byte wt10AndFdStartBits, boolean deactivateLastCard, boolean sendATR, byte numHolder) {
        // Первоначально 11 из-за присутствия wt10 и fd
        byte optionsNum = (byte) (wt10AndFdStartBits & 0b11);
        // Проверяем параметр выключения предыдущей рабочей контактной карты
        optionsNum = (byte) ((optionsNum << 1) + (deactivateLastCard ? 0b1 : 0b0));
        // Проверяем параметр выдачи ATR контактной карты, назначенной рабочей
        optionsNum = (byte) ((optionsNum << 1) + (sendATR ? 0b1 : 0b0));
        // Добавление номера холдера
        optionsNum = (byte) ((optionsNum << 4) + (numHolder & 0xf));
        // Возвращение получившегося байта
        return optionsNum;
    }

}
